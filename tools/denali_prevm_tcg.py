"""Observe four milestones in one restricted pre-VM boot."""
import hashlib
import os
from pathlib import Path
import shutil
import sys
import tempfile

import denali_entry_tcg as entry
from r0 import require
from sources import ROOT

IMAGE = 'f8ea0c677bacc4f0cd6c887de6f58b81218736034c8f8ef1b0c0439c7305aa25'
ENTRY = entry.span.ENTRY
KVA = 0xfffffff00bb997a0
ARM_INIT = 0xfffffff00bb8b2cc
PE = 0xfffffff00c1f1ff4
TOPOLOGY = 0xfffffff00bb9c68c
RTCLOCK = 0xfffffff00bba4cb0
COUNTER = 0xfffffff00bb8bf2c
PROCESSOR = 0xfffffff00b9a904c
TILE = 0xfffffff00c297400
DONE = 0xfffffff00bb8bf20
TRACE = '880375ba32680269fff2d0196f1445b485bf84417bd6afd9c21c6b626864f981'
REGIONS = (f'{entry.FIRST:#x}..0x4cb998ac,{KVA:#x}..0xfffffff00bb998ac,'
           + ','.join(f'{p:#x}+4' for p in (ARM_INIT, PE, TOPOLOGY, RTCLOCK, COUNTER, PROCESSOR, TILE, DONE-4)))


def validate(pcs):
    phases = (KVA, ARM_INIT, PE, TOPOLOGY, RTCLOCK, COUNTER, PROCESSOR, DONE-4)
    require(pcs[:2] == [ENTRY, entry.FIRST] and pcs[-1] == DONE-4 and
            all(pcs.count(p) == 1 for p in phases), 'missing pre-VM milestone')
    positions = [pcs.index(p) for p in phases]
    require(positions == sorted(positions), 'wrong pre-VM order')
    tiles = [(phases[i], phases[j]) for i,j in ((2,3), (3,4), (5,6), (6,7))]
    require(pcs.count(TILE) == 4 and all(pcs[pcs.index(a):pcs.index(b)].count(TILE) == 1 for a,b in tiles),
            'missing milestone tiles')
    require(len(pcs) == 17369 and hashlib.sha256(b''.join(p.to_bytes(8, 'little') for p in pcs)).hexdigest() == TRACE,
            'unexpected pre-VM trace')


if __name__ == '__main__':
    require(len(sys.argv) == 3 and os.geteuid() != 0 and shutil.disk_usage(ROOT).free > 12 << 30, 'workspace, build and space')
    os.umask(0o077)
    build = Path(sys.argv[2]).resolve()
    with (build/'denali-prevm-fileset/kernel.macho').open('rb') as f:
        f.seek(DONE-4-entry.span.VA)
        require(f.read(12) == bytes.fromhex('9f3f03d55f2003d5ffffff17'), 'terminal DSB/WFE drift')
    run = Path(tempfile.mkdtemp(prefix='prevm-tcg-', dir=ROOT/'build'))
    print(run, flush=True)
    print(entry.capture(run, Path(sys.argv[1]).resolve()/'out', build, prevm=True))
