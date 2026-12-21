"""Separate terminal bootstrap-table experiment. No deployment."""
import hashlib
import os
from pathlib import Path
import shutil
import sys
import tempfile

import denali_entry_tcg as entry
from r0 import require
from sources import ROOT

IMAGE = '994253e167ca9a424a78734933b69bd62b66d540ade845fc01105538a10f7c87'
DONE = 0x4cb994d8


def validate(pcs):
    require(pcs[:2] == [entry.span.ENTRY, entry.FIRST] and pcs[-1] == DONE-4, 'entry or barrier missing')
    require(pcs.count(0x4cb99454) == 864 and pcs.count(0x4cb99474) == 2, 'two walks of 432 expected blocks')
    require(pcs.count(0x4cb994c8) == 64, 'row count')
    require(len(pcs) == 23024 and hashlib.sha256(b''.join(p.to_bytes(8, 'little') for p in pcs)).hexdigest() ==
            '4c07e2639b6ea04105d0425780c5d1b266b433df7c87f034f0af5fd8c264a5e1', 'unexpected bootstrap trace')


def geometry(pa, va, size):
    # The pinned start.s builder rounds down both bases, then emits size >> 21 blocks.
    block = 1 << 21
    require(size > 0 and not size % block and pa % block == va % block == 0x4000, 'block geometry')
    blocks = size // block
    counts = tuple(((base >> 21 & 511)+blocks+511)//512 for base in (pa, va))
    require(sum(counts)+2 <= 16 and all((base >> 30 & 255)+n <= 256 for base, n in zip((pa, va), counts)),
            'bootstrap pool or L1 overflow')
    return blocks, counts, (pa-0x4000, pa-0x4000+size)


def check_pool(code, *, c_entry=False):
    # Decode the actual relocated ADRP x25 in the terminal fileset.
    word = int.from_bytes(code[40:44], 'little')
    require(word & 0x9f00001f == 0x90000019, 'not ADRP x25')
    pages = (((word >> 5 & 0x7ffff) << 2 | (word >> 29 & 3)) ^ 0x100000)-0x100000
    offset = (0x4b94000 if c_entry else 0x4b95000)+pages*4096
    require(offset == 0xdd7000 and 0 < offset < offset+65536 <= 0x8804000, 'pool not in kernel head')
    return offset


if __name__ == '__main__':
    require(len(sys.argv) == 3 and os.geteuid() != 0 and shutil.disk_usage(ROOT).free > 12 << 30, 'workspace, build and space')
    os.umask(0o077)
    run = Path(tempfile.mkdtemp(prefix='tables-tcg-', dir=ROOT/'build'))
    print(run, flush=True)
    print(entry.capture(run, Path(sys.argv[1]).resolve()/'out', Path(sys.argv[2]).resolve(), tables=True))
