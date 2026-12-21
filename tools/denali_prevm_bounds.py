"""Bounded pre-VM follow-up: separate bootstrap and DRAM checkpoints."""
import hashlib
import os
from pathlib import Path
import shutil
import struct
import sys
import tempfile

import adt
import denali_entry_tcg as entry
from denali_handoff import BANK, END, OFFSET, SIZE
import denali_prevm_tcg as previous
from r0 import require
from sources import ROOT

IMAGE = '2a04006cbdd4c794a9bfb1467f28c82a79bf8d9a963047dd3e743b5e34f425f4'
ADT = '99b5271e693606b2c7bf82ed169af40d413bde4664ee29ff3186ce060d6ffe5f'
ENTRY = entry.span.ENTRY
COUNTER = 0xfffffff00bb8bf64
DONE = 0xfffffff00bb8bf58
TRACE = 'e82a0d07cfbb939c4b284645d7da16316a69b8a4af1ccdbf0cd91543e3e8cbd0'
STARTUP = 0xfffffff00c2666c4
TIMER_INIT = 0xfffffff00b9ecef4
PHASES = (previous.KVA, previous.ARM_INIT, previous.PE, previous.TOPOLOGY, previous.RTCLOCK, COUNTER,
          STARTUP, TIMER_INIT, previous.PROCESSOR, DONE-4)
REGIONS = (f'{entry.FIRST:#x}..0x4cb998ac,{previous.KVA:#x}..0xfffffff00bb998ac,'
           + ','.join(f'{p:#x}+4' for p in (*PHASES[1:], previous.TILE)))


def contains(dram_base, dram_size, window_base, window_size):
    return (0 <= dram_base <= window_base < 1 << 64 and 0 < window_size <= dram_size < 1 << 64 and
            dram_size <= (1 << 64)-dram_base and window_base-dram_base <= dram_size-window_size)


def field_adt(blob, seed=None):
    # Deliberately describe only the known containing prefix of Linux's observed
    # high RAM bank, not the entire bank. This grants no pages to the loader.
    require(entry.span.digest(blob) == ADT, 'not the known Denali C2 ADT')
    old = adt.decode(blob)
    chosen = old['/chosen']
    db, ds, ws = (struct.unpack('<Q', chosen[k])[0] for k in ('dram-base', 'dram-size', 'darwinboot-memory-size'))
    require((db, ds, ws) == (BANK, SIZE, SIZE) and not contains(db, ds, BANK+OFFSET, ws) and
            BANK+OFFSET+SIZE <= END, 'unexpected measured window')
    pos = entry.span.property_offset(blob, 'dram-size', 8)
    fixed = blob[:pos]+struct.pack('<Q', SIZE+OFFSET)+blob[pos+8:]
    require(contains(db, SIZE+OFFSET, BANK+OFFSET, ws), 'bad corrected window')
    chosen['dram-size'] = struct.pack('<Q', SIZE+OFFSET)
    require(adt.decode(fixed) == old, 'unexpected board ADT delta')
    if seed is not None:
        # PE_get_random_seed returns 0 for an all-zero seed, which panics in
        # bootseed_init before arm_vm_excluded_init. Fill it with host entropy.
        require(len(seed) == 256 and seed != bytes(256), 'boot entropy seed')
        pos = entry.span.property_offset(fixed, 'random-seed', 256)
        fixed = fixed[:pos]+seed+fixed[pos+256:]
        require(adt.decode(fixed)['/chosen']['random-seed'] == seed, 'seed not staged')
    return fixed


def field_adt_full(blob, seed):
    # 12-CPU variant of field_adt: the generator emits dram-size ==
    # darwinboot-memory-size == SIZE (6 GiB) and an all-zero random-seed;
    # widen dram-size by OFFSET and stage host entropy, in place.
    old = adt.decode(blob)
    require(len([k for k in old if k.startswith('/cpus/')]) == 12 and '/psci' in old,
            'not the Denali 12-CPU ADT')
    chosen = old['/chosen']
    db, ds, ws = (struct.unpack('<Q', chosen[k])[0] for k in ('dram-base', 'dram-size', 'darwinboot-memory-size'))
    require((db, ds, ws) == (BANK, SIZE, SIZE) and chosen['random-seed'] == bytes(256),
            'unexpected full ADT window/seed')
    pos = entry.span.property_offset(blob, 'dram-size', 8)
    fixed = blob[:pos]+struct.pack('<Q', SIZE+OFFSET)+blob[pos+8:]
    require(contains(db, SIZE+OFFSET, BANK+OFFSET, ws), 'bad corrected window')
    chosen['dram-size'] = struct.pack('<Q', SIZE+OFFSET)
    require(adt.decode(fixed) == old, 'unexpected full ADT delta')
    require(len(seed) == 256 and seed != bytes(256), 'boot entropy seed')
    pos = entry.span.property_offset(fixed, 'random-seed', 256)
    fixed = fixed[:pos]+seed+fixed[pos+256:]
    require(adt.decode(fixed)['/chosen']['random-seed'] == seed, 'seed not staged')
    return fixed


def validate(pcs):
    require(pcs[:2] == [ENTRY, entry.FIRST] and pcs[-1] == DONE-4 and
            all(pcs.count(pc) == 1 for pc in PHASES), 'missing pre-VM bounds checkpoint')
    p = [pcs.index(pc) for pc in PHASES]
    require(p == sorted(p) and pcs.count(previous.TILE) == 7, 'missing ordered batch checkpoints')
    counts = ((2,3,1), (3,4,1), (5,6,1), (7,8,1), (8,9,3))
    require(all(pcs[p[a]:p[b]].count(previous.TILE) == n for a,b,n in counts), 'misplaced batch tiles')
    require(len(pcs) == 17374 and hashlib.sha256(b''.join(pc.to_bytes(8, 'little') for pc in pcs)).hexdigest() == TRACE,
            'filtered batch trace drift')


if __name__ == '__main__':
    require(len(sys.argv) == 3 and os.geteuid() != 0 and shutil.disk_usage(ROOT).free > 12 << 30, 'workspace, build and space')
    os.umask(0o077)
    build = Path(sys.argv[2]).resolve()
    with (build/'denali-prevm-bounds-fileset/kernel.macho').open('rb') as f:
        f.seek(DONE-4-entry.span.VA)
        require(f.read(12) == bytes.fromhex('9f3f03d55f2003d5ffffff17'), 'terminal DSB/WFE drift')
    run = Path(tempfile.mkdtemp(prefix='prevm-bounds-tcg-', dir=ROOT/'build'))
    print(run, flush=True)
    print(entry.capture(run, Path(sys.argv[1]).resolve()/'out', build, prevm=True, bounds=True))
