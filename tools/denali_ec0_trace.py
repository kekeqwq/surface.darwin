"""Independent checks of the TCG XNU diagnostic, not a decoder for the old S107/E014 photo."""
import binascii
import re
import struct

import c2
import virt_darwin_screen as screen
from r0 import require

BASE = 0xfffffff007004000
SIZE = 0x8804000
CASES = ('nop', 'disarmed', 'zero', 'high')
PHASES = ('before-nop', 'before-high', 'after-nop', 'after-high')
PHASE = '_denali_phase_point'
TRIAL, EVENT = '_denali_ec0_trial', '_denali_ec0_event'
NOP, ZERO, HIGH = '_denali_ec0_nop', '_denali_ec0_zero', '_denali_ec0_high'
SYNC, OBSERVE, COPY, COPIED = '_sleh_synchronous', '_denali_ec0_observe', '_copyin_kern', '_denali_ec0_copied'
POINTS = (TRIAL, EVENT, NOP, ZERO, HIGH, SYNC, OBSERVE, COPY, COPIED, '_pl011_uart_init')
WORDS = {NOP: 0xd503201f, ZERO: 0, HIGH: 0xffffffff}
PANIC = b'Undefined kernel instruction: pc=%p instr=%x @%s:%d\0'


def packet(first, word, last):
    require(all(type(v) is int and 0 <= v < 1 << 32 for v in (first, word, last)), 'not three words')
    header = last >> 16
    crc = binascii.crc_hqx(struct.pack('<IIH', first, word, header), 0xffff)
    offset = first & 0xfffffff
    require(first >> 28 == 10 and offset < SIZE and not offset % 4 and header >> 12 == 13 and
            header & 31 in (4, 5) and crc == last & 65535, 'bad offset, context or CRC')
    return {'kc_offset': offset, 'word': word, 'esr': (header >> 11 & 1) << 25,
            'saved_mode_daif': (header & 31) | (header >> 5 & 15) << 6, 'observer_fpen': header >> 9 & 3}


def decode_strip(raw, *, scale=1):
    """Read all pixels, including gap/guard values. Only 1x is observed in a guest."""
    require(type(scale) is int and scale in (1, 4), 'invalid scale')
    width, height = (800 if scale == 1 else 2880), 8*scale
    require(len(raw) == 4*width*height, 'short or oversized GOP strip')
    pixels = struct.unpack(f'<{width*height}I', raw)
    if not any(pixels):
        return None
    words = []
    expected = [0]*len(pixels)
    x = 128

    def cell(color):
        nonlocal x
        for y in range(height):
            start = y*width+x
            for j in range(6*scale):
                expected[start+j] = color if scale <= y < 7*scale and j < 5*scale else 0xff000000
        x += 6*scale

    cell(0xff20e040)
    for i in range(3):
        if i:
            x += 12*scale  # byte separator plus one extra blank at a word boundary
        word = 0
        for bit in range(32):
            if bit and bit % 8 == 0:
                x += 6*scale
            color = pixels[height//2*width+x+2*scale]
            require(color in (0xffffb020, 0xff00e0ff), 'missing bit cell')
            word |= int(color == 0xff00e0ff) << bit
            cell(color)
        words.append(word)
    cell(0xffd040ff)
    require(tuple(expected) == pixels, 'damaged edges, sentinels or guard band')
    packet(*words)
    return tuple(words)


def checkpoints(cpu, symbols, *, phase=False):
    names = {v: k for k, v in symbols.items()}
    labels = POINTS+(PHASE,) if phase else POINTS
    require(len(names) == len(symbols) and set(symbols) == set(c2.STAGES).union(labels), 'ambiguous PC map')
    names[0x48004000+symbols['__start']-BASE] = 'entry'
    rows = []
    for block in cpu.split(' PC=')[1:]:
        head = re.match(r'([a-f0-9]{16}) X00=([a-f0-9]{16}) X01=([a-f0-9]{16})\nX02=([a-f0-9]{16}) X03=([a-f0-9]{16})\b', block)
        state = re.findall(r'^PSTATE=([a-f0-9]{16}) [^\n]* (EL\d[th]) ', block, re.MULTILINE)
        require(head and len(state) == 1 and state[0][1] == ('EL1t' if rows else 'EL1h'), 'missing EL or registers')
        pc, *regs = (int(x, 16) for x in head.groups())
        require(pc in names and (names[pc] == 'entry') == (not rows), 'unexpected PC or second entry')
        rows.append((names[pc], tuple(regs), int(state[0][0], 16)))
    require(rows and len(rows) == cpu.count('PSTATE=') == cpu.count('PC='), 'malformed trace')
    return rows


def check_phase(case, rows):
    """Chronology must come from the original call boundaries, not the fault PC."""
    require(case in PHASES, 'unknown placement')
    after = case.startswith('after-')
    normal = case.endswith('-nop')
    placement = 2 if after else 1
    stages = range(4 if normal else 3 if after else 1)
    events = [regs for name, regs, _ in rows if name == PHASE]
    require(events == [(i, placement, 0, 3) for i in stages] and
            all(psr & 0x3df == 0x204 for name, _, psr in rows if name == PHASE), 'wrong phase, result or FPEN')
    names = [name for name, _, _ in rows]
    register = '_img4_interface_register'
    count = int(after or normal)
    require(names.count(register) == count and names.count('_image4_v2_interface_register') ==
            names.count('_amfi_interface_register') == int(normal), 'wrong interface chronology')
    injection = [TRIAL, EVENT, EVENT]+([NOP, EVENT] if normal else [HIGH])
    dispatch = [PHASE, register, PHASE]
    expected = ['_OSRuntimeInitializeCPP', PHASE]
    if after:
        expected += dispatch
    expected += injection
    if normal:
        expected += ([] if after else dispatch)+[PHASE]
    at = names.index(PHASE)
    require(at > 0 and names[at-1:at-1+len(expected)] == expected and
            (not normal or names.index('_image4_v2_interface_register') >= at-1+len(expected)), 'placement order')
    return {'phase_events': events, 'img4_interface_register_count': count,
            'returned_before_trial': after, 'placement_path': expected}


def check_rows(case, rows, symbols, image, pixels):
    """The image argument is the pinned flat C2 fileset. Read only the three local labels and XNU panic format."""
    phase = case in PHASES
    extra = check_phase(case, rows) if phase else {}
    if phase:
        case = case.split('-')[1]
    mode = CASES.index(case)+1
    fault, draw = case != 'nop', case in ('zero', 'high')
    trigger = (NOP, HIGH, ZERO, HIGH)[mode-1]
    pc = symbols[trigger]
    names = [name for name, _, _ in rows]
    require(names.count(TRIAL) == 1 and [n for n in names if n in WORDS] == [trigger], 'wrong probe execution')
    for label, word in WORDS.items():
        offset = symbols[label]-BASE
        require(0 <= offset < SIZE and offset % 4 == 0, 'trial range')
        image.seek(offset)
        require(image.read(4) == struct.pack('<I', word), 'trial instruction mismatch')
    index = names.index(TRIAL)
    before = names[:index]
    require(before.count('_pl011_uart_init') == 2 and before[-1] == (PHASE if phase else '_source_corecrypto14_start_once') and
            not set(before).intersection((EVENT, COPY, COPIED, '_panic', '_panic_trap_to_debugger', '_bsd_init')),
            'unexpected pretrial path')
    for i, (name, regs, _) in enumerate(rows):
        if name == SYNC:
            require(i+1 < len(rows) and rows[i+1][0] == OBSERVE and rows[i+1][1][:2] == regs[:2], 'lost context/ESR')
            if i < index or not fault:
                require(regs[1] >> 26 == 0x25, 'unexpected exception outside trial')
        if name == OBSERVE:
            require(i and names[i-1] == SYNC, 'unpaired observation')
    events = [regs for n, regs, _ in rows if n == EVENT]
    require(events[:2] == [(0, mode, 1, 1), (3, mode, int(case != 'disarmed'), 3)], 'bad KC, screen, arming or FPEN')
    trial = [TRIAL, EVENT, EVENT, trigger]
    require(names[index:index+4] == trial and rows[index+3][2] & 0x3df == 0x204, 'wrong trigger mode or DAIF')
    require((pixels is not None) == draw and '_panic_with_options' not in names, 'unexpected screen/panic')
    result = {**extra, 'instruction': WORDS[trigger], 'kc_offset': pc-BASE, 'events': events,
              'synchronous_before_probe': before.count(SYNC), 'packet': pixels}
    if not fault:
        require(events[2:] == [(4, 1, 0, 0)] and names[index+4] == EVENT and
                not set(names).intersection((COPY, COPIED, '_panic', '_panic_trap_to_debugger')) and
                names.count('_bsd_init') == 1 and names.index('_bsd_init') > index+4, 'failed normal return control')
        return result | {'endpoint': 'bsd_init'}
    shown = [EVENT] if draw else []
    path = trial+[SYNC, OBSERVE]+shown+[COPY, COPIED]+shown+['_panic']
    require(names[index:] in (path, path+['_panic_trap_to_debugger']), 'not the original undefined-instruction path')
    frame, esr = rows[index+4][1][:2]
    source, dest, size, _ = rows[names.index(COPY)][1]
    require(frame >= BASE and frame % 16 == 0 and source == pc and dest >= BASE and size == 4 and esr == 0x02000000 and
            rows[names.index(COPIED)][1][:3] == (frame, WORDS[trigger], 0), 'COPYIN, PC, frame or syndrome mismatch')
    fmt = rows[names.index('_panic')][1][0]-BASE
    require(0 <= fmt <= SIZE-len(PANIC), 'invalid panic pointer')
    image.seek(fmt)
    require(image.read(len(PANIC)) == PANIC, 'wrong XNU panic')
    if draw:
        saved = rows[index+3][2] & 0x3df
        require(events[2:] == [(1, esr, saved, 3), (2, *pixels)] and
                packet(*pixels) == {'kc_offset': source-BASE, 'word': WORDS[trigger], 'esr': esr,
                                    'saved_mode_daif': saved, 'observer_fpen': events[1][3]},
                'EL1, instruction, ESR and GOP disagree')
    else:
        require(len(events) == 2, 'observer fired while disarmed')
    return result | {'endpoint': 'XNU undefined instruction panic', 'esr': esr, 'copyin_size': size}


def inspect(case, rec, tmp):
    log = (tmp/'serial.log').read_bytes().decode('ascii', 'strict').replace('\r', '')
    cpu = (tmp/'cpu.log').read_text()
    require(log.count('UEFI firmware (version ') == log.count('UNIXNU: UniXNU ') == log.count(screen.VIDEO+'\n') ==
            log.count('Darwin Kernel Version 25.5.0:') == 1 and 'boot refused:' not in log and
            'load_init_program:' not in log and not (tmp/'anon.ram').exists() and
            re.fullmatch(r'qemu-system-aarch64: terminating on signal 15 from pid [1-9][0-9]* \([^\n]*\)\n',
                         (tmp/'qemu.log').read_text()), 'wrong firmware/console or host exit')
    symbols = rec['symbols']
    observed = c2.verify(log, cpu, rec['report'], symbols)
    steps = c2.boot_steps()
    end = 16 if case in ('nop', 'before-nop', 'after-nop') else 8 if case == 'after-high' else 7
    require([name for name in observed if name in steps] == steps[:end], 'startup path')
    pixels = decode_strip((tmp/'strip.bin').read_bytes())
    with (tmp/'synthetic/EFI/UniXNU/Payloads/kernel.macho').open('rb') as image:
        return check_rows(case, checkpoints(cpu, symbols, phase=case in PHASES), symbols, image, pixels)
