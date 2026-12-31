"""Bind the S130 comparison to two linked images, actual EL1 packets and the two captured GOP banks."""
import json
import os
import re
import struct
import sys
import tempfile
from pathlib import Path

import denali_hint_menu as menu
import denali_hint_tcg as guest
from denali_hint_tcg import CASES, COLD, HELPER, MENU, WINDOW, bundle, gop, layout, span
from denali_protection_evidence import record
from denali_protection_tcg import FIELD, MARK, PROFILE, PROTECT, STOP, cal, old, records
from r0 import require, sha
from sources import ROOT

CAPTURES = dict(zip(CASES, ('7luqpmn5', '0gvo74aq', 'vge1ono4'), strict=True))
PINS = dict(zip(CASES, (
    '25f279404ee37ae8ba782ea74f0562ffa5d54b77ca0c43db88d5065c7a702093',
    'dbfa6fc9e3f033a9276ee20576033961cca1ea1578eac771d2e53bfa4f315a7e',
    '272aa8298ce673086f4e4646cc659cda6d6176e9775408da16380ef5a15a51c1'), strict=True))
HINT = 1 << 52
ASSERT = '!kva_active || (ppte[i] == ARM_PTE_EMPTY) || ((ppte[i] & ARM_PTE_HINT) == (ptmp & ARM_PTE_HINT))'
PAGE = 0x19c000
EVIDENCE = ROOT/'evidence/denali-hint-tcg.json'


def ledger(case):
    return WINDOW/('ledger-hint-'+case+'-'+CAPTURES[case])


def static(work):
    require(work in (FIELD, WINDOW), 'not a release pair')
    parent = layout.WINDOWS[0] if work == WINDOW else layout.FIELDS[0]
    desc = HELPER+'.__desc.96'
    mapped = layout.symbols(parent, {HELPER, COLD, desc, '_use_contiguous_hint'})
    image = layout.fileset(work).read_bytes()
    base, size = layout.segments(image, 0x198000, 2)['__DATA_CONST']
    native = layout.segments((work/PROFILE/'mach.development.bcm2837').read_bytes(), 0, 2)['__DATA_CONST']
    require(native[1] == size, 'different constant data length')
    delta = base-native[0]
    config, descriptor = (mapped[key][0]+delta for key in ('_use_contiguous_hint', desc))
    helper, cold = (mapped[key][0]+0x4648000 for key in (HELPER, COLD))
    require(base <= config < descriptor < base+size-20 and struct.unpack_from('<Q', image, config) == (1,),
            'different default')
    # ADRP x8 with LDR w8 / ADD x8. Check the relocated linked instructions, not the native object.
    def target(pc, add):
        a, b = struct.unpack_from('<II', image, pc)
        require(a & 0x9f00001f == 0x90000008 and b & 0xffc003ff == (0x91000108 if add else 0xb9400108),
                'different address producer')
        pages = ((a >> 29) & 3) | (((a >> 5) & 0x7ffff) << 2)
        return (pc & ~4095)+(((pages ^ 0x100000)-0x100000) << 12)+((b >> 10) & 4095)*(1 if add else 4)

    require(target(helper+0x264, False) == config and target(cold+4, True) == descriptor and
            image[helper+0x26c:helper+0x278] == bytes.fromhex('88000034 13000014 21004cb2') and
            image[helper+0x2a8:helper+0x2bc] == bytes.fromhex('c87a7cf8 a8feffb4 080101ca 68fea7b6 1f000014') and
            image[cold+12:cold+16] == bytes.fromhex('80ff37d4'), 'different flag, compare or BRK')
    layout.branch(image, helper+0x334, cold)
    line, source, expr = struct.unpack_from('<IQQ', image, descriptor)
    number = line >> 8
    require(line == 1376 << 8 and image[source & 0xffffffff:].split(b'\0', 1)[0] == b'arm_vm_init.c' and
            image[expr & 0xffffffff:].split(b'\0', 1)[0] == ASSERT.encode() and
            (work/PROFILE/'arm_vm_init.c').read_text().splitlines()[number-1].strip() == 'assert('+ASSERT+');',
            'other assertion descriptor')
    text, length = layout.segments(image, 0x198000, 2)['__TEXT']
    first = ((span.VA+text+65535) & ~65535)-span.VA
    require(first == PAGE and first+65536 <= text+length, 'different first complete group')
    return {'default': 1, 'helper_offset': hex(helper), 'assert_offset': hex(cold+12),
            'assert_line': number, 'inner_text': hex(text), 'first_64k_group': hex(first)}


def pixels(raw, success):
    if success:
        return bundle.tcg.pixels(raw)
    require(len(raw) == 64*3200, 'short display')
    font = {ch: rows for rows, ch in gop.font().items()}
    for y in range(32):
        for i, ch in enumerate('S130'):
            bits = font[ch][(y-2)//4] if 2 <= y < 30 else 0
            row = tuple(0xffffffff if x < 20 and bits & (16 >> (x//4)) else 0xff000000 for x in range(24))
            require(struct.unpack_from('<24I', raw, 3200*y+96*i) == row, 'not an S130 glyph')
        pos = (32+y)*3200+384*4
        require(raw[pos:pos+1024] == (b'\xff'*128+bytes(128))*3+bytes(256), 'not S046 through S048')
        pos += 1024
        require(raw[pos:pos+640] == (struct.pack('<I', 0xff20e040)*12 + struct.pack('<I', 0xff000000)*4)*5+
                bytes(320), 'not five interval tiles')
    return 32*(96+256+160)


def page_checks(cpu, rows, success):
    blocks = cpu.split(' PC=')[1:]
    require(len(rows) == len(blocks), 'different packets')
    def regs(i):
        result = tuple(int(x, 16) for x in re.findall(r'\bX\d\d=([a-f0-9]{16})\b', blocks[i]))
        require(len(result) == 31, 'partial register set')
        return result

    indices = [i for i, row in enumerate(rows) if row.name == 'hint.compare']
    # The zero run contains two byte-identical consecutive pre-instruction
    # packets for KC+0xd8c000. Retain both in the raw ledger and count this address once.
    if success:
        require(indices.count(1434) == 1 and blocks[1433] == blocks[1434] and regs(1434)[24] == span.VA+0xd8c000,
                'unexpected duplicate or other address')
        indices.remove(1434)
    ends = [(0x8000, 0x1fc000), (0xbfc000, 0xdc0000), (0xf00000, 0xffc000),
            (0x19fc000, 0x1ac8000), (0xdc0000, 0xdfc000), (0xdfc000, 0xefc000)] if success else [(0x8000, PAGE+4096)]
    offsets = [p for lo, hi in ends for p in range(lo, hi, 4096)]
    require(len(indices) == len(offsets), 'different number of L3 checks')
    for ix, off in zip(indices, offsets, strict=True):
        vals = regs(ix)
        old_page, new_page = vals[8], vals[1]
        expected = 0x60000000000683 | (0x48004000+off)
        require(vals[24] == span.VA+off and vals[2] == 0x48004000+off and vals[28] == (vals[24] >> 12) & 511 and
                rows[ix].psr == 0x204 and new_page == expected and
                old_page ^ new_page == (0 if 0x198000 <= off < 0x1fc000 else 0x80) |
                (HINT if off == PAGE and not success else 0), 'different page, PA, hint or permissions at '+hex(off))
    focus = indices[offsets.index(PAGE)]
    v = regs(focus)
    if not success:
        require([r.name for r in rows[focus+1:]] == ['hint.changed', 'hint.fail', COLD, '_panic', '_panic_trap_to_debugger']
                and all(regs(i)[8] == HINT and regs(i)[24] == v[24] and regs(i)[1] == v[1] for i in range(focus+1, focus+4))
                and rows[-3].lr == guest.points()[HELPER]+0x338 and rows[-2].args[0] == span.VA+0x22fb74,
                'different error branch or panic')
    return {'l3_comparisons': len(indices), 'repeated_packet': int(success), 'focus_offset': hex(PAGE), 'old_pte': hex(v[8]), 'new_pte': hex(v[1]),
            'xor': hex(v[8]^v[1]), 'hint_changed': bool((v[8]^v[1]) & HINT)}


def inspect(case, reference):
    d = ledger(case)
    require(cal.private(d) and sha(d/'run.json') == PINS[case], 'other capture')
    files = ('cpu.log', 'serial.log', 'banks.bin', 'qemu.log', 'run.json')
    require(all((d/k).resolve(strict=True) == d/k and (d/k).is_file() and (d/k).stat().st_uid == os.getuid() and
                (d/k).stat().st_nlink == 1 and (d/k).stat().st_mode & 0o777 == 0o600 and
                0 < (d/k).stat().st_size < 12 << 20 for k in files), 'unexpected local evidence')
    rec = json.loads((d/'run.json').read_bytes())
    pid = rec.pop('qemu_pid')
    with tempfile.TemporaryDirectory(dir=WINDOW) as folder:
        tmp = Path(folder)
        require(rec == guest.recipe(tmp, case) and type(pid) is int and pid > 0, 'other guest recipe')
        old.check_files(tmp, rec)
    log = (d/'serial.log').read_text(errors='replace')
    require(log.count('DARWINBOOT: command line: ') == 1 and
            'DARWINBOOT: command line: '+guest.args(case)+'\n' in log and log.count('Exiting boot services.') == 1 and
            re.fullmatch(r'qemu-system-aarch64: terminating on signal 15 from pid [1-9][0-9]* \([^\n]*\)\n',
                         (d/'qemu.log').read_text()), 'other boot or termination')
    cpu = (d/'cpu.log').read_text()
    syms = rec['symbols']
    rows, irq = records(cpu, syms)
    success = case == 'zero'
    require(not irq and len(rows) == (2313 if success else 942), 'other CPU stream')
    extra = guest.points()
    main = [x for x in rows if x.name not in extra]
    prefix = [(x.name, x.psr) for x in main]
    i = next(i for i, x in enumerate(rows) if x.name == 's130.return')
    require([r.name for r in rows[i-5:i+4]] == [*bundle.tcg.PAINT, 's130.return', PROTECT, HELPER, 'hint.compare']
            and rows[i-5].w0 == 130 and rows[i-5].lr == syms['s130.return'] and rows[i-1].w0 == 1 and
            rows[i-5].frame == rows[i].frame == rows[i+1].frame and rows[i+1].lr == syms['prelink.return'] and
            rows[i+1].args == (span.VA+0x8000, 0xdb8000, 0, 1) and
            rows[i+2].args == (span.VA+0x8000, span.VA+0x1fc000, span.VA+0x8000, 0), 'different boundary')
    if success:
        require(prefix == reference and main[-1].name == STOP and all(r.name not in
                ('hint.changed', 'hint.fail', COLD) for r in rows), 'expected normal terminal interval')
        bundle.tcg.interval(main, syms, old.ranges())
    else:
        require(prefix == reference[:480]+[('_panic', 0x204), ('_panic_trap_to_debugger', 0x204)] and
                'prelink.return' not in [r.name for r in rows], 'different panic or other continuation')
    audit = page_checks(cpu, rows, success)
    result = {'args': guest.args(case), 'logs': {k: sha(d/k) for k in files}, 'filtered_records': len(rows),
              'draws_from_s48': [r.w0 for r in main[423:] if r.name == MARK],
              's130_return': True, 'prelink_return': success, 's049_stop': success, 'panic': not success,
              'verified_pixels': pixels((d/'banks.bin').read_bytes(), success)}
    return pid, rec, result | audit


def verify():
    require(os.geteuid() and sha(bundle.WINDOW/'verified.json') == bundle.WINDOW_PIN, 'different previous control')
    bundle.tcg.qualify()
    r = json.loads((bundle.WINDOW/'verified.json').read_bytes())
    require(all(sha(bundle.WINDOW/k) == v for k, v in r['capture'].items()), 'different previous logs')
    ref, irq = records((bundle.WINDOW/'cpu.log').read_text(), json.loads((bundle.WINDOW/'run.json').read_bytes())['symbols'])
    require(not irq and len(ref) == 531 and ref[480].name == 'prelink.return', 'different reference')
    runs = {k: inspect(k, [(x.name, x.psr) for x in ref]) for k in CASES}
    base = runs['zero'][1]
    require(len({row[0] for row in runs.values()}) == 3 and all(
            rec == base | {'case': k, 'files': base['files'] | {MENU: rec['files'][MENU]}} for k, (_, rec, _) in runs.items())
            and runs['one'][2]['logs']['banks.bin'] == runs['default'][2]['logs']['banks.bin'] !=
            runs['zero'][2]['logs']['banks.bin'], 'different guest inputs or pixels')
    return {'scope': 'Diskless narrow TCG sibling only. No fault PC or page-table registers were measured on Surface.',
            'live_sha256': menu.LIVE, 'reference': bundle.WINDOW_PIN, 'image': bundle.tcg.WIN_IMAGE,
            'field_image': bundle.tcg.IMAGE, 'assertion': ASSERT, 'source': 'arm_vm_init.c',
            'static': {'field': static(FIELD), 'narrow': static(WINDOW)}, 'distinct_guests': True,
            'only_normalized_input_difference': MENU, 'hint_bit': 52,
            'guests': {k: result for k, (_, _, result) in runs.items()},
            'inputs': {p: sha(ROOT/p) for p in ('tools/denali_hint_tcg.py', 'tools/denali_hint_verify.py',
                                                'tools/denali_protection_live.py', 'tools/denali_hint_menu.py')}}


if __name__ == '__main__':
    require(len(sys.argv) == 1, 'fixed logs only')
    os.umask(0o077)
    record(EVIDENCE, verify())
