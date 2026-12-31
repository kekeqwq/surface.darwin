"""EL1 diskless positive and refusal controls for the return-code bank."""
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import efi
import lease
from denali_ec0_control import checksum
from denali_return_record import STEPS, packet
from r0 import require, sha
from sources import ROOT
from span_image import QEMU

CASES = ('zero', 'error', 'max', 'keep-first', 'absent', 'not-returned', 'regression',
         'unpaired', 'other-step', 'changed-at-111', 'unknown-saved-bit', 'unknown-current-bit')


def verify(raw):
    rows = raw.decode('ascii').splitlines()
    require(len(rows) == len(CASES), 'missing case')
    results = {}
    for i, (name, line) in enumerate(zip(CASES, rows, strict=True)):
        require(re.fullmatch('[0-9a-f]{48}', line), 'UART word count')
        index, valid, *words, pixels = [int(line[j:j+8], 16) for j in range(0, 48, 8)]
        require(index == i and valid == int(i < 4), 'control ordering or acceptance: '+name)
        if i >= 4:
            require(words == [0, 0, 0] and pixels == checksum([], 0), 'unexpected packet or pixels')
            results[name] = None
            continue
        rec = packet(*words)
        phase = 11 if i == 0 else 15
        require(rec == {'step': STEPS[i], 'phase_on_return': 11, 'phase': phase,
                        'result_u32': (0, 0xdc008017, 0xffffffff, 1)[i], 'load_requests': 1,
                        'load_returns': int(i != 0)} and pixels == checksum(words, phase), 'raw result or frame mismatch')
        results[name] = rec | {'words': words, 'bank_fnv32': pixels}
    return results


def run():
    require(os.geteuid() and len(sys.argv) == 1, 'non-root, no arguments')
    os.umask(0o077)
    qemu, _ = lease.firmware()
    require(sha(qemu) == QEMU, 'unexpected QEMU')
    work = Path(tempfile.mkdtemp(prefix='return-code-control-', dir=ROOT/'build'))
    print(work, flush=True)
    runs = []
    for n in ('a', 'b'):
        obj, elf = work/(n+'.o'), work/(n+'.elf')
        subprocess.run([efi.CLANG/'clang', '--target=aarch64-none-elf', '-O2', '-ffreestanding', '-mgeneral-regs-only',
                        '-Wall', '-Wextra', '-Werror', '-c', ROOT/'probe/test_return.c', '-o', obj], check=True, timeout=20)
        subprocess.run([efi.LLD/'ld.lld', '-m', 'aarch64elf', '-Ttext=0x40080000', '-e', '_start', obj, '-o', elf],
                       check=True, timeout=10)
        p = subprocess.run([qemu, '-machine', 'virt,accel=tcg,gic-version=3', '-cpu', 'cortex-a710',
                            '-smp', '1', '-m', '128', '-nodefaults', '-nic', 'none', '-display', 'none',
                            '-serial', 'stdio', '-monitor', 'none', '-kernel', elf], stdin=subprocess.DEVNULL,
                           capture_output=True, timeout=10, check=True)
        require(not p.stderr, 'unexpected guest diagnostics')
        (work/(n+'.uart')).write_bytes(p.stdout)
        runs.append({'elf': sha(elf), 'cases': verify(p.stdout)})
    require(runs[0] == runs[1], 'nonreproducible observer control')
    (work/'verified.json').write_text(json.dumps(runs[0], indent=2)+'\n')
    print(sha(work/'verified.json'))


if __name__ == '__main__':
    run()
