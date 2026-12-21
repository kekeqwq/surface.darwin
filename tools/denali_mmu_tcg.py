"""Physical to high-KVA transition, bounded stack exercise and display-only L3 alias."""
import hashlib
import os
from pathlib import Path
import shutil
import sys
import tempfile

import denali_entry_tcg as entry
from r0 import require
from sources import ROOT

IMAGE = '15efb7839dc0edcd37d285b38af5fcb6c54da6d2e19550be8c4633b44ab0efd3'
KVA = 0xfffffff00bb9975c
DONE = KVA+0x100
REGIONS = f'{entry.FIRST:#x}..0x4cb99864,{KVA:#x}..{DONE+8:#x}'


def validate(pcs):
    require(pcs[:2] == [entry.span.ENTRY, entry.FIRST] and pcs[-1] == DONE-4, 'entry or barrier missing')
    require(pcs.count(KVA) == 1 and all(p >= KVA for p in pcs[pcs.index(KVA):]), 'virtual entry')
    require(pcs.count(KVA+0xf0) == 64 and pcs.count(KVA+0x8c) == 2, 'row or stack count')
    require(len(pcs) == 32273 and hashlib.sha256(b''.join(p.to_bytes(8, 'little') for p in pcs)).hexdigest() ==
            '399633b40c34c3f355ed7ba2e9d1159deef94e76936e5309fa1d6de3f576b972', 'MMU trace drift')


def mappings(pa, size, fb, stride, head):
    from denali_tables_tcg import geometry
    va = entry.span.VA
    _, counts, _ = geometry(pa, va, size)
    require((pa, size, fb, stride) in ((0x880004000, 6 << 30, 0xe4800000, 11520),
                                     (entry.span.PA, entry.span.SIZE, 0x7c7a0000, 3200)), 'unapproved layout')
    require(sum(counts)+2 <= 15 and counts[0] == max(1, size >> 30), 'display L3 overlaps bootstrap pool')
    start = pa-0x4000+(2 << 20)
    end = start+(68 << 21)
    require(pa < start < end <= pa+head and not (start < fb+stride*128 and fb < end), 'head or display overlap')
    require(all((v >> 21 & 511)+68 < 500 for v in (pa, va)), 'reserved slot overlap')
    alias = (pa & -(1 << 30))+(500 << 21)
    physical = fb+64*stride
    require(physical % 4096 == 0 and 64*stride % 4096 == 0 and 64*stride <= 2 << 20, 'partial display pages')
    # Pool, code, TTBR0 helper, PAC state, interrupt/exception stack slots and boot args.
    for off, n in ((0xdd7000, 65536), (0x4b93488, 4), (0x4b9505c, 2060), (0x4b9b760, 16),
                   (0x5888000, 4096), (0x87f3ff0, 16), (0x87fbff0, 16), (0x8804000, 0x480)):
        require(start <= pa+off < pa+off+n <= end, 'bootstrap reference outside mapped blocks')
    return start, end, alias, physical, stride//64


if __name__ == '__main__':
    require(len(sys.argv) == 3 and os.geteuid() != 0 and shutil.disk_usage(ROOT).free > 12 << 30, 'workspace, build and space')
    os.umask(0o077)
    run = Path(tempfile.mkdtemp(prefix='mmu-tcg-', dir=ROOT/'build'))
    print(run, flush=True)
    print(entry.capture(run, Path(sys.argv[1]).resolve()/'out', Path(sys.argv[2]).resolve(), mmu=True))
