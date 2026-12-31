"""EL1 controls for the two field builds. Never writes or discovers a disk."""
import binascii
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from functools import lru_cache
from pathlib import Path

import denali_counts_control as baseline
import denali_interval as interval
import denali_root_loop_tcg as linked
import efi
import lease
from denali_ec0_control import checksum
from denali_method_live import font
from r0 import require, sha
from sources import ROOT
from span_image import QEMU

STEPS = (*interval.STEPS, 136, 137, 138, 139, 140)
CASES = (*interval.STEPS, 125, 141, 0xffffffff, 126, 135, 132, 133, 134, 136, 137, 136, 137, 137,
         138, 139, 140, 138, 139, 140, 139, 140)
TEST = '756e43b694e101b1d55ec6eecbe96d9b71d68dc6a23e652cf53f2cc379d24c44'
WIDTHS = (2880, 800, 799, 2881)


@lru_cache(maxsize=96)
def expected(step, pitch, reset=False):
    pixels = [0x12345678]*(2880*32+2)
    if pitch is None and step <= 999:
        glyphs = {key: value for value, key in font().items()}
        for i, ch in enumerate(f'S{step:03d}'):
            for y in range(32):
                bits = glyphs[ch][(y-2)//4] if 2 <= y < 30 else 0
                for x in range(24):
                    pixels[1+2880*y+24*i+x] = 0xffffffff if x < 20 and bits & (16 >> (x//4)) else 0xff000000
    elif pitch in (800, 2880) and 138 <= step <= 140:
        for y in range(32):
            left = 1+y*pitch+16
            if reset or step == 138:
                pixels[left:left+96] = [0xff20e040]*24 + [0xff000000]*72
            if step != 138:
                cell = left+(32 if step == 139 else 64)
                color = 0xffffa000 if step == 139 else 0xff20e040
                pixels[cell:cell+32] = [color]*24+[0xff000000]*8
    elif pitch in (800, 2880) and step in STEPS:
        for y in range(32):
            start = 1+y*pitch+608+16*((step-136) % 12)
            pixels[start:start+16] = [0xff20e040]*12+[0xff000000]*4
    value = 2166136261
    for pixel in pixels:
        value = (value ^ pixel)*16777619 & 0xffffffff
    return value


def packet(first, result, last):
    require(all(type(n) is int and 0 <= n <= 0xffffffff for n in (first, result, last)), 'invalid packet words')
    if (last >> 16) & 255 not in (136, 137, 138, 139, 140):
        return interval.packet(first, result, last)
    header = last >> 16
    saved, phase = (first >> 16) & 15, (header >> 8) & 15
    require(first & 0xffc00000 == 0xd2800000 and header >> 12 == 15 and saved & 9 == 9 and saved & phase == saved
            and binascii.crc_hqx(struct.pack('<IIH', first, result, header), 65535) == last & 65535,
            'invalid root-loop packet')
    fixed, eng = (first >> 8) & 255, first & 255
    return {'step': header & 255, 'phase_on_return': saved, 'phase': phase, 'result_u32': result,
            'init': bool(first & (1 << 20)), 'loaded': bool(first & (1 << 21)),
            'static': fixed if fixed != 255 else None, 'engineering': eng if eng != 255 else None}


def verify(raw):
    lines = raw.decode('ascii').splitlines()
    require(len(lines) == len(CASES), 'incomplete interval controls')
    result = []
    for i, (step, line) in enumerate(zip(CASES, lines, strict=True)):
        require(re.fullmatch('[0-9a-f]{104}', line), 'bad interval UART')
        el, index, observed, valid, a, b, c, bank, glyph, *tiles = [int(line[n:n+8], 16) for n in range(0, 104, 8)]
        require(el == 4 and index == i and observed == step and valid == int(i < 10 or 16 <= i <= 19 or 23 <= i <= 25 or i >= 29) and
                glyph == expected(step, None) and tiles == [expected(step, w, i >= 29) for w in WIDTHS],
                'wrong labels or tiles at case '+str(i))
        if valid:
            decoded = packet(a, b, c)
            require(decoded == {'step': step, 'phase_on_return': 11, 'phase': 15,
                    'result_u32': 0xdc008017 if i == 16 else 0, 'init': i != 16, 'loaded': i != 16,
                    'static': None if i == 17 else 0 if i == 16 else 2, 'engineering': 0 if i == 16 else 1}
                    and bank == checksum([a, b, c], 15), 'wrong observed packet or pixels')
        else:
            require(a == b == c == 0 and bank == checksum([], 0), 'invalid packet painted')
        result.append({'step': step, 'words': [a, b, c] if valid else None, 'bank': bank, 'glyph': glyph, 'tiles': tiles})
    return result


def run():
    require(os.geteuid() and shutil.disk_usage(ROOT).free > (10 << 30)+(640 << 20), 'non-root and free space')
    require(sha(ROOT/'probe/test_root_loop.c') == TEST, 'changed root-loop harness')
    linked.qualify()
    qemu, _ = lease.firmware()
    require(sha(qemu) == QEMU and sha(ROOT/'probe/test_counts.c') ==
            '020779e9b87f9d740de24ec49f383bbb1fb9e579c9d90a8df898d2d241006c9b', 'changed controls')
    work = Path(tempfile.mkdtemp(prefix='root-loop-control-', dir=ROOT/'build'))
    print(work, flush=True)
    result = {}
    for tag, check in (('counts', baseline.verify), ('root_loop', verify)):
        runs = []
        for name, field in zip(('a', 'b'), linked.FIELDS, strict=True):
            dest = work/(name+'-'+tag)
            obj, elf, raw = [dest.with_suffix(ext) for ext in ('.o', '.elf', '.uart')]
            subprocess.run([efi.CLANG/'clang', '--target=aarch64-none-elf', '-O2', '-ffreestanding',
                            '-mgeneral-regs-only', '-Wall', '-Wextra', '-Werror', '-I', field/interval.PROFILE,
                            '-I', ROOT/'probe', '-c', ROOT/'probe'/('test_'+tag+'.c'), '-o', obj], check=True, timeout=20)
            subprocess.run([efi.LLD/'ld.lld', '-m', 'aarch64elf', '-Ttext=0x40080000', '-e', '_start', obj,
                            '-o', elf], check=True, timeout=10)
            p = subprocess.run([qemu, '-machine', 'virt,accel=tcg,gic-version=3', '-cpu', 'cortex-a710', '-smp', '1',
                                '-m', '128', '-nodefaults', '-nic', 'none', '-display', 'none', '-serial', 'stdio',
                                '-monitor', 'none', '-kernel', elf], stdin=subprocess.DEVNULL, capture_output=True,
                               timeout=20, check=True)
            require(not p.stderr, 'unexpected QEMU output')
            raw.write_bytes(p.stdout)
            runs.append({'elf': sha(elf), 'uart': sha(raw), 'cases': check(p.stdout)})
        require(runs[0] == runs[1], 'different control binaries or output')
        result[tag] = runs[0]
    out = work/'verified.json'
    with out.open('x') as f:
        f.write(json.dumps(result, indent=2)+'\n')
    print(sha(out), [len(r['cases']) for r in result.values()])


if __name__ == '__main__':
    os.umask(0o077)
    require(len(sys.argv) == 1, 'fixed controls only')
    run()
