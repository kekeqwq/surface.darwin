"""Diskless simulation of preformatted panic fragments and forwarding to an unchanged character sink."""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import efi
import lease
from r0 import require, sha
from sources import ROOT
from span_image import QEMU

CASES = ('early', 'late', 'long-token', 'empty', 'truncated', 'caller', 'format', 'phase',
         'unpublished', 'idle', 'slide', 'not-panic')


def fnv(data):
    value = 2166136261
    for b in data:
        value = (value ^ b)*16777619 & 0xffffffff
    return value


def verify(data):
    lines = data.decode('ascii').splitlines()
    require(len(lines) == len(CASES), 'missing cases')
    result = {}
    blank = fnv([0x12345678]*(32*2880+2))
    for i, (name, line) in enumerate(zip(CASES, lines, strict=True)):
        case, marks, last, src, truncated, count, forwarded, pixels = [int(line[n:n+8], 16) for n in range(0, 64, 8)]
        fragment = line[64:]
        expected = {0: 'MISSING ???: BOARD-KEY_FOO.', 1: 'MISSING ???: BOARD-KEY_FOO.',
                    2: 'DATA ? STOP', 4: 'ABC '*27}.get(i, '')
        chars = b'Missing  123: board-key_Foo.\nignore' if i in (1, 5, 6, 7, 8, 10) else b''
        mode = 1 if i in (0, 2, 4) else 2 if i in (1, 3) else 0
        require(case == i and fragment == expected and src == mode and truncated == (i == 4) and
                (marks, last) == ((1, 115) if mode == 2 else (0, 0)) and
                (count, forwarded) == (len(chars), fnv(chars)) and (pixels != blank) == bool(fragment),
                'unexpected simulation: '+line)
        result[name] = {'source': src, 'fragment': fragment, 'pixels': pixels, 'forwarded': count, 'marks': marks}
    require(len({v['pixels'] for v in result.values()}) == 5, 'status/fragment rendering collision')
    return result


def run():
    require(os.geteuid() and len(sys.argv) == 1, 'non-root, no arguments')
    os.umask(0o077)
    qemu, _ = lease.firmware()
    require(sha(qemu) == QEMU, 'unexpected QEMU')
    work = Path(tempfile.mkdtemp(prefix='panic-reason-control-', dir=ROOT/'build'))
    print(work, flush=True)
    runs = []
    for n in ('a', 'b'):
        obj, elf = work/(n+'.o'), work/(n+'.elf')
        subprocess.run([efi.CLANG/'clang', '--target=aarch64-none-elf', '-O2', '-ffreestanding', '-mgeneral-regs-only',
                        '-Wall', '-Wextra', '-Werror', '-c', ROOT/'probe/test_reason.c', '-o', obj], check=True, timeout=20)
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
