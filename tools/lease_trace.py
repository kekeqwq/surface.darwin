"""Verify P1's exact UEFI call interval in the pinned QEMU virt firmware, not on a Surface."""
import re
from collections import Counter

from r0 import require

CASES = {'denali': 'CPU', 'headless': 'GOP', 'short': 'SHORT', 'lease': 'RELEASED'}
# Addresses below are only in the EDK2 TCG fixture, never SPR/SoC/physical target addresses.
# Check them against the function pointers supplied to the application and both sides of each call.
RETURN = 0x4768d964
BASE = 0x48200000
RELOCATED = 0x6c44b000
ENTRY = 0x101c
SERVICES = {'denali': 0x17d0, 'tcg': 0x17b8}
CALLS = ('locate', 'measure', 'wait', 'take', 'give', 'text', 'map')
RETURNS = {'denali': (0x1160, 0x1194, 0x133c, 0x1694, 0x1728, 0x1834, 0x1a98),
           'tcg': (0x1154, 0x1188, 0x1330, 0x167c, 0x1710, 0x181c, 0x1a80)}
FIRMWARE = {'take': 0x47695798, 'give': 0x47695830, 'map': 0x47696914, 'stall': 0x47688348, 'locate': 0x4768a784}
OUTPUT = {'headless': 0x6fcbd048, 'short': 0x57cb5048, 'denali': 0x6fcb5048, 'lease': 0x6fcb5048}
NESTED = 0x6fd5a278
EVENTS = ('pl011_write', 'pflash_io_write', 'pflash_data_write', 'pflash_data_write_block', 'pflash_write_block_erase',
          'pflash_sector_erase_start', 'pflash_chip_erase_start', 'virtio_blk_handle_read', 'virtio_blk_handle_write',
          'qemu_system_shutdown_request', 'qemu_system_powerdown_request', 'arm_psci_call')
DR = re.compile(rb'pl011_write addr 0x000 value 0x000000([0-9a-f]{2}) reg DR')
WORD = rb'([0-9a-f]{16})'
CPU = re.compile(rb' PC='+WORD+b''.join((b'\n' if (i+1) % 3 == 0 else b' ')+f'X{i:02d}='.encode()+WORD for i in range(31))+
                 rb'  SP='+WORD+rb'\nPSTATE='+WORD+rb' [NZCV-]{4} EL[0-3][ht]\n')


def profile(case):
    require(case in CASES, 'unknown P1 case')
    return 'denali' if case == 'denali' else 'tcg'


def points(case):
    name = profile(case)
    base = RELOCATED if name == 'denali' else BASE
    end = {s+'_ret': base+v for s, v in zip(CALLS, RETURNS[name], strict=True)}
    result = {'entry': base+ENTRY, 'services': base+SERVICES[name], **FIRMWARE, 'text': OUTPUT[case],
              **end, 'exit': RETURN, 'nested_ret': NESTED}
    if case != 'lease':
        del result['nested_ret']
    require(len(result) == len(set(result.values())), 'aliased P1 checkpoints')
    return result


def parse(trace, serial, case):
    """Reconstruct all console bytes from DR writes. No trace clipping at the application return."""
    checkpoint = points(case)
    pcs = {pc: label for label, pc in checkpoint.items()}
    require(0 < len(trace) <= 16 << 20 and trace.endswith(b'\n') and 0 < len(serial) <= 128 << 10, 'P1 capture bounds')
    uart = bytearray()
    events = [Counter(), Counter(), Counter()]
    calls, psci, aliases = [], [], []
    state = pos = 0
    previous_end, previous_cpu = -1, b''
    collapsed = False
    while pos < len(trace):
        if trace.startswith(b' PC=', pos):
            match = CPU.match(trace, pos)
            require(match, 'incomplete EFI CPU state')
            pos = match.end()
            pc, *regs, sp, flags = (int(v, 16) for v in match.groups())
            label = pcs.get(pc)
            require(label, 'unexpected EFI checkpoint')
            adjacent = previous_end == match.start() and previous_cpu == match[0]
            previous_end, previous_cpu = pos, match[0]
            # TCG can report a pre-TB state twice with no intervening trace event.
            # Allow only the one observed Denali ConOut edge for the CPU refusal word.
            # No normalization of the raw trace, UART data, device events or returned registers.
            if (adjacent and state == 1 and case == 'denali' and label == 'text' and
                    regs[30] == checkpoint['text_ret'] and uart.endswith(b'\r\nP1 RESULT ')):
                require(not collapsed, 'excess P1 repeated text checkpoint')
                collapsed = True
                continue
            if label == 'entry':
                require(not state, 'multiple EFI entries')
                state = 1
            if state == 1:
                require(flags & 15 == 5 and match[0].endswith(b' EL1h\n') and sp and not sp % 16,
                        'P1 requires EL1h and aligned stack')
                calls.append((label, tuple(regs), sp, len(uart)))
                if label == 'exit':
                    state = 2
            elif label == 'locate_ret':
                # UiApp reuses this virtual address AFTER the relocated Denali image has returned.
                # Accept only its observed, different link register and ordered three-call signature.
                require(case == 'denali' and state == 2 and b'BdsDxe: starting Boot0000 "UiApp"' in uart and
                        regs[30] == 0x6c461dbc and not regs[0], 'unexpected reuse of P1 code address')
                aliases.append(regs[1])
            else:
                require(label in {*FIRMWARE, 'text', 'exit', 'nested_ret'}, 'P1 code outside entry/return')
            continue
        end = trace.index(b'\n', pos)
        line = trace[pos:end]
        pos = end+1
        if match := DR.fullmatch(line):
            uart.append(int(match[1], 16))
            continue
        require(state != 1, 'non-console device event during P1')
        if re.fullmatch(rb'pl011_write addr 0x0[0-9a-f]{2} value 0x[0-9a-f]{8} reg (CR|IBRD|FBRD|LCRH|RSR)', line):
            continue
        if match := re.fullmatch(rb'arm_psci_call PSCI Call x0=0x'+WORD+rb'(?: x[1-3]=0x[0-9a-f]{16}){3} cpuid=0x0', line):
            require(state == 0, 'late PSCI request')
            psci.append(int(match[1], 16))
            continue
        if re.fullmatch(rb'virtio_blk_handle_read vdev 0x[0-9a-f]+ req 0x[0-9a-f]+ sector [0-9]+ nsectors [1-9][0-9]*', line):
            events[state]['fat_reads'] += 1
            continue
        match = re.fullmatch(rb'pflash_(io_write|data_write_block) virt.flash1: (?:data )?offset:0x[0-9a-f]+ size:4 '
                             rb'value:0x[0-9a-f]+ (?:counter:0x[0-9a-f]+|wcycle:[0-9]+)', line)
        require(match, 'unparsed device event, FAT write or power request')
        events[state][match[1].decode()] += 1
    require(state == 2 and uart == serial and psci == [0x80000000, 0x84000050], 'incomplete P1 return, UART or PSCI trace')
    before, during, after = events
    require(not during and before['fat_reads'] and before['io_write'] and before['data_write_block'] and after['fat_reads'],
            'missing private flash or FAT read controls')
    require(aliases == ([21, 10, 36] if case == 'denali' else []), 'unexpected UiApp trace')
    if collapsed:
        print('P1 denali: one adjacent identical CPU snapshot at the refusal ConOut; raw trace unchanged')
    return calls, {'before': dict(before), 'after': dict(after), 'post_return_ui_aliases': len(aliases)}


def messages(case, ticks, available):
    """Exactly one ConOut call per element; the last follows the final Stall."""
    denali, success = profile(case) == 'denali', case == 'lease'
    mapped = case in ('short', 'lease')
    require((864000 <= ticks <= 3840000 if mapped else not ticks), 'counter or Stall interval')
    require((available == 0x17bfc000 if success else 0 < available <= 0x0fbfc000 if case == 'short' else not available)
            and not available % 4096, 'available window size')
    item = '0' if success else '8000000000000013'
    return ['\r\nDENALI-P1 '+profile(case).upper()+' ENTER\r\n', 'EL=', '1', ' MIDR=', '414fd0b1', ' HZ=', '124f800',
            ' TICKS=', f'{ticks:x}', '\r\nGOP WIDTH=', '320' if mapped else '0', ' HEIGHT=', '258' if mapped else '0',
            ' ROW=', 'c80' if mapped else '0', '\r\nMAP STRIDE=', '30' if mapped else '0', ' AVAILABLE=', f'{available:x}',
            ' WANT=', '180000000' if denali else '10000000', ' DELTA=', '404000' if mapped else '0',
            '\r\nALLOC=', item, ' FREE=', item, '\r\nMAPS=', '3' if success else '1' if mapped else '0',
            ' HELD=', str(int(success)), ' RESTORED=', str(int(success)), '\r\nP1 RESULT ', CASES[case], '\r\n',
            'DENALI-P1 DONE\r\n']


def verify_calls(case, rows, raw):
    p = points(case)
    base = p['entry']-ENTRY
    require(len(rows) > 3 and [r[0] for r in rows[:2]] == ['entry', 'services'] and rows[-1][0] == 'exit', 'P1 boundary')
    _, r, sp, start = rows[0]
    _, result, end_sp, end = rows[-1]
    require(all(r[:2]) and r[2] == p['entry'] and r[30] == p['exit'] and sp == end_sp and
            not result[0] and result[30] == p['exit'], 'EFI application entry or return status')
    table = rows[1][1]
    require(table[:6] == (*FIRMWARE.values(), p['text']) and table[30] == base+0x10c8 and
            rows[1][2:] == (sp-400, start), 'wrong firmware service table')
    body = raw[start:end]
    ticks, free = [re.findall(b' '+name+rb'=([0-9a-f]{1,16})\b', body) for name in (b'TICKS', b'AVAILABLE')]
    require(len(ticks) == len(free) == 1, 'P1 report fields')
    parts = messages(case, int(ticks[0], 16), int(free[0], 16))
    require(b''.join(part.encode() for part in parts) == body and raw.count(b'DENALI-P1 ') == 2 and
            b'BdsDxe: starting Boot0001 "UEFI Misc Device"' in raw[:start] and
            raw[end:].startswith(b'BdsDxe: loading Boot0000 "UiApp"') and
            b'BdsDxe: starting Boot0000 "UiApp"' in raw[end:] and not re.search(rb'ASSERT|Synchronous Exception', raw),
            'wrong P1 report or no BDS return')
    i = 2
    at = start
    nmap = 0
    def pop(label):
        nonlocal i
        require(i < len(rows)-1 and rows[i][0] == label and rows[i][3] == at, 'unexpected call or UART position: '+label)
        _, regs, frame, _ = rows[i]
        require(0 < sp-frame < 4096, 'unexpected application stack')
        i += 1
        return regs
    def returned(label, status=0):
        frame = rows[i-(5 if label == 'take' else 1)][2]
        ret = pop(label+'_ret')
        require(ret[0] == status and ret[30] == p[label+'_ret'] and rows[i-1][2] == frame,
                'EFI status, stack or return edge: '+label)
    def write(index):
        nonlocal at
        regs = pop('text')
        require(regs[30] == p['text_ret'] and regs[0] == rows[2][1][0] != 0 and sp-4096 < regs[1] < sp, 'ConOut call')
        at += len(parts[index])
        returned('text')
    def stall(label, usec):
        regs = pop('stall')
        require(regs[30] == p[label+'_ret'] and regs[0] == usec, 'unexpected Stall')
        returned(label)
    def sample():
        nonlocal nmap
        regs = pop('map')
        size, buf, key, stride, version = regs[:5]
        require(regs[30] == p['map_ret'] and buf == base+0x3018 and size == sp-128-32*nmap and
                (key, stride, version) == (size+16, size+8, size+24), 'wrong memory map buffer or fields')
        returned('map')
        nmap += 1
    write(0)
    if case != 'denali':
        regs = pop('locate')
        require(regs[30] == p['locate_ret'] and regs[:2] == (base+0x3000, 0) and sp-4096 < regs[2] < sp, 'GOP lookup')
        returned('locate', 0x800000000000000e if case == 'headless' else 0)
    if case in ('short', 'lease'):
        stall('measure', 50000)
        sample()
    if case == 'lease':
        regs = pop('take')
        require(regs[:4] == (2, 1, 65536, sp-88) and regs[30] == p['take_ret'], 'AllocateAddress request')
        # EDK2 itself asks twice for a one-page BootServicesData allocation inside this call.
        # These are not requests for the test window. Do not suppress them or assume they were freed.
        for _ in range(2):
            sub = pop('take')
            require(sub[30] == NESTED and sub[:3] == (0, 4, 1) and sp-4096 < sub[3] < regs[3], 'unknown firmware allocation')
            returned('nested')
        returned('take')
        sample()
        release = pop('give')
        require(release[:2] == (0x48404000, 65536) and release[30] == p['give_ret'], 'wrong FreePages range')
        returned('give')
        sample()
    for idx in range(1, len(parts)-1):
        write(idx)
    stall('wait', 10000000 if case == 'denali' else 1000000)
    write(-1)
    require(i == len(rows)-1 and at == end, 'unexpected trailing EFI activity')
    return {'profile': profile(case), 'verdict': CASES[case], 'calls_to_get_memory_map': nmap,
            'application_allocations': int(case == 'lease'), 'application_frees': int(case == 'lease'),
            'nested_firmware_allocations': 2 if case == 'lease' else 0, 'returned_to_bds': True,
            'conout_calls': len(parts), 'application_interval_flash_commands': 0, 'application_interval_fat_reads': 0,
            'fat_write_events': 0, 'post_entry_psci_calls': 0}


def verify(case, trace, serial):
    calls, controls = parse(trace, serial, case)
    report = verify_calls(case, calls, serial)
    print('P1', case, report['verdict'], 'observed:', controls)
    return report, controls
