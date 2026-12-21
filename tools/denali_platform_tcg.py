"""Trace boot argument copying and the stock pre-VM Platform Expert phase."""
import hashlib
import os
from pathlib import Path
import shutil
import sys
import tempfile

import denali_entry_tcg as entry
from r0 import require
from sources import ROOT

IMAGE = '0fc6192ae7e889937047a789a828653d4efe3ffd60149073e87a6297c7c28f80'
ENTRY = entry.span.ENTRY
KVA = 0xfffffff00bb997a0
ARM_INIT = 0xfffffff00c297400
STATIC_IF = 0xfffffff00b9c57e4
ARGS_COPIED = 0xfffffff00c297ad0
PE_RETURN = 0xfffffff00c297b04
PE = 0xfffffff00c1f1ff4
DT_INIT = 0xfffffff00c1eedd4
DT_LOOKUP = 0xfffffff00c1ef2ac
DONE = 0xfffffff00c297c58
TRACE = '7544cb5f2f00bb612da1c567c4472581fdf874454ae7abcf738b5b4eb1e2e50b'
REGIONS = (f'{entry.FIRST:#x}..0x4cb998ac,{KVA:#x}..0xfffffff00bb998ac,'
           f'{ARM_INIT:#x}+4,{STATIC_IF:#x}+4,{ARGS_COPIED:#x}+4,{PE:#x}+4,{DT_INIT:#x}+4,'
           f'{DT_LOOKUP:#x}+4,{PE_RETURN:#x}..{DONE-4:#x}')


def validate(pcs):
    required = (KVA, ARM_INIT, STATIC_IF, ARGS_COPIED, PE, DT_INIT, DT_LOOKUP)
    require(pcs[:2] == [ENTRY, entry.FIRST] and pcs[-1] == DONE-4 and all(p in pcs for p in required), 'missing pre-VM phase')
    require(pcs.count(PE_RETURN) == 1 and pcs.index(PE_RETURN) > pcs.index(DT_INIT), 'pre-VM platform call did not return')
    positions = [pcs.index(p) for p in required]
    require(positions == sorted(positions) and all(pcs.count(p) == 1 for p in required[:-1]), 'unexpected pre-VM sequence')
    require(len(pcs) == 45095 and hashlib.sha256(b''.join(p.to_bytes(8, 'little') for p in pcs)).hexdigest() == TRACE,
            'unexpected filtered platform trace')


if __name__ == '__main__':
    require(len(sys.argv) == 3 and os.geteuid() != 0 and shutil.disk_usage(ROOT).free > 12 << 30, 'workspace, build and space')
    os.umask(0o077)
    build = Path(sys.argv[2]).resolve()
    with (build/'denali-platform-fileset/kernel.macho').open('rb') as f:
        f.seek(DONE-4-entry.span.VA)
        require(f.read(12) == bytes.fromhex('9f3f03d55f2003d5ffffff17'), 'terminal DSB/WFE drift')
    run = Path(tempfile.mkdtemp(prefix='platform-tcg-', dir=ROOT/'build'))
    print(run, flush=True)
    print(entry.capture(run, Path(sys.argv[1]).resolve()/'out', build, platform=True))
