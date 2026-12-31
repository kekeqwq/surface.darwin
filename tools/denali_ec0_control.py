"""Diskless EL1 control for the field observer with simulated saved frames and RAM pixels."""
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
from r0 import require, sha
from sources import ROOT
from span_image import QEMU

CASES = ('high', 'zero-after-registration', 'high-both', 'unarmed', 'data-abort', 'copy-error',
         'changed-pc', 'changed-psr', 'slide', 'outside', 'user', 'return')


def checksum(words, phase):
    row = [0x12345678]*2880
    body = row.copy()
    x = 128
    if words:
        cells = [0xff20e040]
        for i, n in enumerate(words):
            if i:
                cells += [None, None]
            for j in range(32):
                if j and j % 8 == 0:
                    cells.append(None)
                cells.append(0xff00e0ff if (n >> j) & 1 else 0xffffb020)
        cells.append(0xffd040ff)
        for color in cells:
            if color is not None:
                row[x:x+24] = [0xff000000]*24
                body[x:x+24] = [color]*20+[0xff000000]*4
            x += 24
        require(x == 2792, 'field packet overlaps phases')
    if phase:
        row[2800:] = [0xff000000]*80
        for n in range(4):
            start = 2800+20*n
            body[start:start+20] = [0xff20e040 if phase & 1 << n else 0xffb04040]*16+[0xff000000]*4
    value = 2166136261
    for pixel in [0x12345678]+row*4+body*24+row*4+[0x12345678]:
        value = (value ^ pixel)*16777619 & 0xffffffff
    return value


def verify(data):
    lines = data.decode('ascii').splitlines()
    require(len(lines) == len(CASES), 'missing observer controls')
    result = {}
    for i, (name, line) in enumerate(zip(CASES, lines, strict=True)):
        header = 0xdfe4
        phase = {0: 1, 1: 3, 2: 7, 3: 0, 4: 0, 11: 11}.get(i, 1)
        record = []
        if i <= 2:
            first, word = 0xa4b90138, 0 if i == 1 else 0xffffffff
            crc = binascii.crc_hqx(struct.pack('<IIH', first, word, header), 0xffff)
            record = [first, word, header << 16 | crc]
        count = 2 if record else int(i != 3)
        step = {3: 0, 4: 113, 11: 111}.get(i, 115)
        display = checksum(record, phase)
        values = [i, count, step, int(bool(record)), *(record or [0, 0, 0]), display, 0x40000000]
        require(line == ''.join(f'{v:08x}' for v in values), f'wrong observation: {name}: {line}')
        result[name] = {'marks': count, 'last': step, 'packet': record, 'tags': phase, 'bank_fnv32': display}
    return result


def run():
    require(os.geteuid() and len(sys.argv) == 1, 'non-root, no arguments')
    os.umask(0o077)
    qemu, _ = lease.firmware()
    require(sha(qemu) == QEMU, 'unexpected QEMU')
    work = Path(tempfile.mkdtemp(prefix='ec0-field-control-', dir=ROOT/'build'))
    print(work, flush=True)
    runs = []
    for n in ('a', 'b'):
        obj, elf = work/(n+'.o'), work/(n+'.elf')
        subprocess.run([efi.CLANG/'clang', '--target=aarch64-none-elf', '-O2', '-ffreestanding', '-mgeneral-regs-only',
                        '-Wall', '-Wextra', '-Werror', '-c', ROOT/'probe/test_ec0_field.c', '-o', obj], check=True, timeout=20)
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
