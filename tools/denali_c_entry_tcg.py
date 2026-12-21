"""Trace the terminal C entry and both header reads in an isolated TCG guest."""
import hashlib
import os
import struct
from pathlib import Path
import shutil
import sys
import tempfile

import collection
import denali_entry_tcg as entry
from r0 import require
from sources import ROOT

IMAGE = 'bc7ec062a3030c93b71390124e3734228f5a4b606b61cd847f8d2e172699a41e'
ENTRY = 0x4cb96488
FIRST = 0x4cb9805c
VIRTUAL = 0xfffffff00bb987a8
ARM_INIT = 0xfffffff00c296400
DONE = ARM_INIT+0x114  # WFE following the DSB in the linked arm_init body
REGIONS = f'{FIRST:#x}..0x4cb988b4,{VIRTUAL:#x}..0xfffffff00bb988b4,{ARM_INIT:#x}..{DONE-4:#x}'
TRACE = 'b6a126fa5e206e7daa433303d0d1d859639098dee5ee08f68d12c50fb8dfd320'


def headers(data):
    require(len(data) == 0x19a000 and struct.unpack_from('<4I', data, 12) == (12, 94, 6840, 0),
            'outer header geometry')
    matches = []
    for cmd, pos, size in collection.commands(data, 0, 12):
        if cmd == 0x80000035:
            va, off, name = struct.unpack_from('<QQI', data, pos+8)
            require(32 <= name < size, 'bad fileset member name')
            if data[pos+name:pos+size].split(b'\0', 1)[0] == b'com.apple.kernel':
                matches.append((va, off))
    require(matches == [(entry.span.VA+0x198000, 0x198000)] and
            struct.unpack_from('<3I', data, 0x19800c) == (2, 26, 6032), 'inner header geometry')
    require(len(list(collection.commands(data, 0x198000, 2))) == 26, 'invalid inner commands')
    return [(4, 2), (412, 2)]


def verify_image(image):
    with image.open('rb') as f:
        headers(f.read(0x19a000))
        f.seek(DONE-4-entry.span.VA)
        require(f.read(12) == bytes.fromhex('9f3f03d55f2003d5ffffff17'), 'terminal DSB and WFE changed')


def validate(pcs):
    require(pcs[:2] == [ENTRY, FIRST] and pcs.count(ARM_INIT) == 1 and pcs.count(VIRTUAL) == 1 and
            pcs.index(VIRTUAL) < pcs.index(ARM_INIT) and pcs[-1] == DONE-4, 'missing virtual to C path')
    require(len(pcs) == 36895 and hashlib.sha256(b''.join(p.to_bytes(8, 'little') for p in pcs)).hexdigest() == TRACE,
            'unexpected C-entry trace')


if __name__ == '__main__':
    require(len(sys.argv) == 3 and os.geteuid() != 0 and shutil.disk_usage(ROOT).free > 12 << 30, 'workspace, build and space')
    os.umask(0o077)
    run = Path(tempfile.mkdtemp(prefix='c-entry-tcg-', dir=ROOT/'build'))
    print(run, flush=True)
    build = Path(sys.argv[2]).resolve()
    verify_image(build/'denali-c-entry-fileset/kernel.macho')
    print(entry.capture(run, Path(sys.argv[1]).resolve()/'out', build, c_entry=True))
