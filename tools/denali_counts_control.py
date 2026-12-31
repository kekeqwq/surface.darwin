"""EL1 RAM controls for the S046–49 counter packets. No external media."""
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import denali_counts as counts
import denali_counts_tcg as tcg
import efi
import lease
from denali_ec0_control import checksum
from r0 import require, sha
from sources import ROOT
from span_image import QEMU

CASES = ('complete', 'called-empty', 'static-only', 'one-plus-two', 'not-called-error', 'max-exact',
         'saturated', 'saturated-static', 'absent', 'not-returned', 'phase-regression', 'bad-phase',
         'bad-save', 'before', 'after')
VALID = ((46, 11, 15, 0, True, True, 2, 1), (47, 11, 15, 0, True, False, 0, 0),
         (48, 11, 15, 0, True, True, 2, 0), (49, 11, 15, 0, True, True, 1, 2),
         (49, 9, 9, 0xdc008017, False, False, 0, 0), (49, 15, 15, 0xffffffff, True, True, 254, 254),
         (48, 11, 15, 0, True, True, None, None), (49, 11, 15, 1, True, True, None, 1))


def verify(raw):
    lines = raw.decode('ascii').splitlines()
    require(len(lines) == len(CASES), 'missing EL1 case')
    results = {}
    for i, (name, line) in enumerate(zip(CASES, lines, strict=True)):
        require(re.fullmatch('[0-9a-f]{56}', line), 'EL1 UART format')
        el, index, valid, *words, pixels = [int(line[n:n+8], 16) for n in range(0, 56, 8)]
        require(el == 4 and i == index and valid == int(i < len(VALID)), 'EL1 ordering or acceptance')
        if not valid:
            require(words == [0]*3 and pixels == checksum([], 0), 'invalid sample drew a bank')
            results[name] = None
            continue
        rec = counts.packet(*words)
        require(tuple(rec[k] for k in ('step', 'phase_on_return', 'phase', 'result_u32', 'init', 'loaded',
                                       'static', 'engineering')) == VALID[i] and pixels == checksum(words, rec['phase']),
                'bad counter, return or guarded pixels')
        results[name] = rec | {'words': words, 'bank_fnv32': pixels}
    return results


def run():
    require(os.geteuid() and len(sys.argv) == 1, 'non-root, no arguments')
    os.umask(0o077)
    tcg.qualify()
    qemu, _ = lease.firmware()
    require(sha(qemu) == QEMU, 'other emulator')
    work = Path(tempfile.mkdtemp(prefix='counts-control-', dir=ROOT/'build'))
    print(work, flush=True)
    runs = []
    for n, src in (('a', tcg.FIELD), ('b', tcg.FIELD.with_name('counts-field-rrhlein0'))):
        headers = src/counts.PROFILE
        for f in ('denali_return.inc', 'denali_counts.h', 'denali_return.h', 'denali_ec0_field_display.h', 'denali_ec0_packet.h'):
            require(sha(headers/f) == sha(tcg.FIELD/counts.PROFILE/f), 'changed observer')
        obj, elf = work/(n+'.o'), work/(n+'.elf')
        subprocess.run([efi.CLANG/'clang', '--target=aarch64-none-elf', '-O2', '-ffreestanding', '-mgeneral-regs-only',
                        '-Wall', '-Wextra', '-Werror', '-I', headers, '-c', ROOT/'probe/test_counts.c', '-o', obj],
                       check=True, timeout=20)
        subprocess.run([efi.LLD/'ld.lld', '-m', 'aarch64elf', '-Ttext=0x40080000', '-e', '_start', obj, '-o', elf],
                       check=True, timeout=10)
        p = subprocess.run([qemu, '-machine', 'virt,accel=tcg,gic-version=3', '-cpu', 'cortex-a710', '-smp', '1',
                            '-m', '128', '-nodefaults', '-nic', 'none', '-display', 'none', '-serial', 'stdio',
                            '-monitor', 'none', '-kernel', elf], stdin=subprocess.DEVNULL, capture_output=True,
                           timeout=12, check=True)
        require(not p.stderr, 'unexpected diagnostic output')
        (work/(n+'.uart')).write_bytes(p.stdout)
        runs.append({'elf': sha(elf), 'uart': sha(work/(n+'.uart')), 'cases': verify(p.stdout)})
    require(runs[0] == runs[1], 'nonreproducible observer control')
    (work/'verified.json').write_text(json.dumps(runs[0], indent=2)+'\n')
    print(sha(work/'verified.json'))


if __name__ == '__main__':
    run()
