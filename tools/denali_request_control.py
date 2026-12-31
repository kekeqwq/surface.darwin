"""Decoder and independent diskless EL1 controls for the upper debugger request bank."""
import binascii
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import efi
import lease
from denali_ec0_control import checksum
from r0 import require, sha
from sources import ROOT
from span_image import QEMU

OPS = ('none', 'stackshot', 'reset-pgo', 'panic', 'debugger', 'breakpoint')
CASES = (*OPS, 'idle', 'returned', 'slide', 'outside', 'invalid-return', 'unknown-op')


def packet(first, text, last):
    require(all(type(x) is int and 0 <= x <= 0xffffffff for x in (first, text, last)), 'not a packet')
    head, crc = last >> 16, last & 65535
    phase, op = head >> 8 & 15, head >> 4 & 15
    caller, fmt = first & 0xfffffff, text & 0xfffffff
    invalid = 0xfffffff
    require(first >> 28 == 11 and text >> 28 == 12 and head >> 12 == 14 and
            phase in (1, 3, 5, 7) and op < len(OPS) and
            (caller == invalid or caller < 0x8804000 and not caller % 4) and
            (fmt == invalid or fmt < 0x8804000 and head & 3) and
            (not head & 8 or head & 4 and caller != invalid) and
            binascii.crc_hqx(struct.pack('<IIH', first, text, head), 65535) == crc, 'invalid request or CRC')
    return {'operation': OPS[op], 'phase': phase, 'primary_caller': bool(head & 8), 'caller_supplied': bool(head & 4),
            'format_supplied': bool(head & 2), 'message_supplied': bool(head & 1),
            'origin_offset': None if caller == invalid else caller, 'text_offset': None if fmt == invalid else fmt}


def verify(data):
    lines = data.decode('ascii').splitlines()
    require(len(lines) == len(CASES), 'missing control')
    results = {}
    for i, (name, line) in enumerate(zip(CASES, lines, strict=True)):
        require(len(line) == 48, 'wrong record length')
        case, state, a, b, c, pixels = [int(line[n:n+8], 16) for n in range(0, 48, 8)]
        require(case == i, 'case ordering')
        if i in (6, 7, 8, 11):
            require((state, a, b, c, pixels) == (int(i in (7, 11)), 0, 0, 0, checksum([], 0)), 'unexpected output')
            results[name] = None
            continue
        r = packet(a, b, c)
        require(state == 2 and r['operation'] == (name if i < 6 else 'panic') and r['phase'] == 3 and
                r['primary_caller'] == (i == 3) and r['caller_supplied'] == (i in (3, 9)) and
                r['format_supplied'] == (i in (3, 9)) and r['message_supplied'] == (i >= 3) and
                r['origin_offset'] == (None if i == 10 else 0x1234568 if i == 3 else 0x49715b4) and
                r['text_offset'] == (0x112233 if i == 3 else None if i < 3 or i == 9 else 0x234567) and
                pixels == checksum([a, b, c], 3), 'wrong observation or rendered bank')
        results[name] = {'packet': [a, b, c], 'decoded': r, 'bank_fnv32': pixels}
    return results


def run():
    require(os.geteuid() and len(sys.argv) == 1, 'non-root, no arguments')
    os.umask(0o077)
    qemu, _ = lease.firmware()
    require(sha(qemu) == QEMU, 'unexpected QEMU')
    work = Path(tempfile.mkdtemp(prefix='debug-request-control-', dir=ROOT/'build'))
    print(work, flush=True)
    runs = []
    for n in ('a', 'b'):
        obj, elf = work/(n+'.o'), work/(n+'.elf')
        subprocess.run([efi.CLANG/'clang', '--target=aarch64-none-elf', '-O2', '-ffreestanding', '-mgeneral-regs-only',
                        '-Wall', '-Wextra', '-Werror', '-c', ROOT/'probe/test_debug_request.c', '-o', obj], check=True, timeout=20)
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
