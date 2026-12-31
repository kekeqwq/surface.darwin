"""Compile and exercise one private EFI entry layout without altering the original gate or host firmware."""
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from denali_interval_bundle import old
from denali_protection import one
from denali_root_loop_layout import ENTRY, FIRST, TTB
from denali_window_object import CFLAGS, probe
from r0 import require, sha
from sources import ROOT, check

GATE = ROOT/'probe/denali_marker_gate.c'
DISPATCH = ROOT/'probe/denali_marker_dispatch.c'
TEST = ROOT/'tests/denali_marker_gate.c'
PINS = {GATE: '06976d68729377aaaf0b850795b4930ce6b61a5cbb3c1dee393d7b72afa84cd6',
        DISPATCH: 'c1772111ca00ee8e063ff53e13db7e3f5870e9d2b16330de96bdded12a73dce7',
        TEST: 'fb1b63b493118c523caadceec742ff48d10ae83a761a7ab66a37c446be3587e8',
        GATE.with_suffix('.h'): 'ddd1ccec26e8d4a3299ad0f04c9cb0bae75be440e7190eb96c58c6cc8811b2fa'}
BASE = 0x880004000
OLD_ENTRY = 0x4b93488
DRIVER = 'RootLoop.efi'


def relocate(src):
    # Only fixed addresses, exactly one entry accepted by this image.
    for old_pc, new_pc, count in ((OLD_ENTRY, ENTRY, 3), (0x4b93000, ENTRY & -4096, 1), (0x4b9505c, FIRST, 1),
                                  (0x4b9a000, 0x4b9b000, 1), (0x4b9b5d8, TTB, 1)):
        require(src.count(hex(old_pc)) == count, 'unexpected fixed address count '+hex(old_pc))
        src = src.replace(hex(old_pc), hex(new_pc))
    require(src.count('Kernel.Entry - Kernel.Base != 0x4b94488') == 1 and
            src.count('Address + 0x4b94488)) != 0x140006f5') == 2 and
            src.count('Address + 0x4b9605c), FirstCpuCode') == 1 and
            src.count('Address + 0x4b9c5d8), SetTtb') == 1 and
            src.count('Address + 0x4b94000, 0x3000') == src.count('Address + 0x4b9b000, 0x2000') == 1,
            'field head interval or comparison sites changed')
    return src


def gate():
    require(all(sha(p) == v for p, v in PINS.items()) and BASE+ENTRY == 0x884b98488, 'other terminal layout')
    return one(GATE.read_text(), 'ENTRY_OFFSET UINT64_C(0x4b93488)', 'ENTRY_OFFSET UINT64_C(0x4b94488)')


def host():
    with tempfile.TemporaryDirectory(dir=ROOT/'build') as tmp:
        work = Path(tmp)
        src = work/GATE.name
        src.write_text(gate())
        test = work/'test.c'
        mu = check('edk2')/'MdePkg/Include'
        db = check('DarwinBoot')/'DarwinBootPkg/Driver'
        includes = ['-fshort-wchar', '-isystem', mu, '-isystem', mu/'AArch64', '-isystem', db, '-I', ROOT/'probe']
        for source, pc, stale in ((GATE, OLD_ENTRY, ENTRY), (src, ENTRY, OLD_ENTRY)):
            body = TEST.read_text().replace('../probe/', '')
            if pc == ENTRY:
                body = one(body, '0x884b97488', hex(BASE+pc))
            body = one(body, '    reset(); req.entry_pa++;', f'''    reset(); req.entry_pa = UINT64_C({BASE+stale:#x});
    assert(denali_marker_gate(&req) == MARKER_REFUSE && !gets && !exits);
    reset(); req.entry_pa = UINT64_C(0x884b96488);
    assert(denali_marker_gate(&req) == MARKER_REFUSE && !gets && !exits);
    reset(); req.entry_pa++;''')
            test.write_text(body)
            out = work/f'test-{pc:x}'
            require('-DNDEBUG' not in CFLAGS and '-fsanitize=address,undefined' in CFLAGS, 'assertions or sanitizer')
            subprocess.run([probe.CC, *CFLAGS, *includes, '-DMARKER_DISPATCH_HOST_TEST', '-DDENALI_FIRST_CPU_ONLY',
                            source, DISPATCH, test, '-o', out], cwd=work, check=True, timeout=30)
            require(probe.run(out) == '', 'terminal gate mock failure')
    return {'new_entry_pa': hex(BASE+ENTRY), 'old_entry_pa': hex(BASE+OLD_ENTRY), 'cross_entry_refused': True,
            'map_mutations_per_layout': 45, 'sanitizers': ['address', 'undefined'], 'hardware_calls': False}


def link(work, src, code, blocks):
    shadow = old.driver.shadow
    _, make, flags, includes = shadow.build_inputs()
    entry = shadow.MODULE/'OUTPUT/Entry.obj'
    require(sha(entry) == old.driver.marker_live.ENTRY and not any(work.iterdir()), 'other EFI inputs')
    path, pe = work/'DarwinBoot.c', work/'VmDisplay.dll'
    with path.open('x') as f:
        f.write(src)
    local = work/GATE.name
    with local.open('x') as f:
        f.write(gate())
    raw, symbols, _ = shadow.link_driver(pe, path, make, flags, includes,
        ['-DDENALI_FIELD_HEAD=1', '-DDENALI_FIELD_TAIL=1', '-DDENALI_FIRST_CPU_ONLY=1'],
        [local, DISPATCH], [entry])
    require(code in raw and all(block in raw for block in blocks) and 'XNU ENTRY: M within 30s'.encode('utf-16le') in raw
            and all(key in symbols for key in ('denali_marker_gate', 'denali_marker_dispatch', 'DarwinEnter')),
            'missing EFI guards')
    old.gic.convert(old.GENFW, pe, work/DRIVER)
    final = (work/DRIVER).read_bytes()
    require(code in final and all(block in final for block in blocks), 'GenFw lost comparison bytes')
    return sha(path), sha(pe), sha(work/DRIVER)


if __name__ == '__main__':
    os.umask(0o077)
    require(os.geteuid() and len(sys.argv) == 1, 'fixed mock only')
    print(host())
