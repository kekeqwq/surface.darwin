"""Observe the original fileset relocation path plus a terminal post-return checkpoint."""
import hashlib
import os
from pathlib import Path
import shutil
import sys
import tempfile

import denali_entry_tcg as entry
from r0 import require
from sources import ROOT

IMAGE = '8b52ba71e8ee1c5175db7a744d98e99205172cefb9caf7e8ae8852880f436f95'
ENTRY = entry.span.ENTRY
KVA = 0xfffffff00bb997a0
ARM_INIT = 0xfffffff00c297400
REBASE = 0xfffffff00bb8b2cc
SET_HEADER = 0xfffffff00c1f0c94
DONE = 0xfffffff00c29757c
TRACE = '96337f8051b2074e2a3914b29e020451cf16b4fb163549cf1329a69f995a7b5e'
REGIONS = (f'{entry.FIRST:#x}..0x4cb998ac,{KVA:#x}..0xfffffff00bb998ac,'
           f'{ARM_INIT:#x}..{DONE-4:#x},{REBASE:#x}+4,{SET_HEADER:#x}+4')


def validate(pcs):
    require(pcs[:2] == [ENTRY, entry.FIRST] and pcs[-1] == DONE-4, 'missing entry or terminal DSB')
    require(all(pcs.count(pc) == 1 for pc in (KVA, ARM_INIT, REBASE, SET_HEADER)) and
            pcs.index(KVA) < pcs.index(ARM_INIT) < pcs.index(REBASE) < pcs.index(SET_HEADER), 'missing original rebase path')
    require(len(pcs) == 40993 and hashlib.sha256(b''.join(pc.to_bytes(8, 'little') for pc in pcs)).hexdigest() == TRACE,
            'unexpected relocation trace')


if __name__ == '__main__':
    require(len(sys.argv) == 3 and os.geteuid() != 0 and shutil.disk_usage(ROOT).free > 12 << 30, 'workspace, build and space')
    os.umask(0o077)
    build = Path(sys.argv[2]).resolve()
    with (build/'denali-rebase-fileset/kernel.macho').open('rb') as f:
        f.seek(DONE-4-entry.span.VA)
        require(f.read(12) == bytes.fromhex('9f3f03d55f2003d5ffffff17'), 'terminal DSB/WFE drift')
    run = Path(tempfile.mkdtemp(prefix='rebase-tcg-', dir=ROOT/'build'))
    print(run, flush=True)
    print(entry.capture(run, Path(sys.argv[1]).resolve()/'out', build, rebase=True))
