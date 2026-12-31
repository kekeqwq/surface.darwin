"""Build a read-only cache of genuine sectors for the auxiliary first mount.

This is not a complete system image or an installation source. It contains the
original partition tables, iSC and initial APFS metadata. Unavailable sectors
are hard read failures. Only verified runs of all zero bytes may read as zero.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import tempfile
from uuid import UUID

import denali_26c91_system_snapshot as system
import denali_26c91_volumes as v
from denali_26c91_yoga_source import CHUNK, fingerprint
from denali_26c91_ipsw import sha
from denali_protection_evidence import record
from r0 import require
from sources import ROOT

INSTALL = v.WORK/'apple-tfxwzbz_'
CACHE = v.WORK/'first-mount'
FILE = 'SYSTEM01.BIN'
INDEX = CACHE/'extents.json'
OUT = ROOT/'evidence/denali-26c91-first-mount.json'
MIB = 1 << 20
COVER = 2048*MIB


def inputs():
    require(sha(INDEX) == '6bf923f317b9bc41f43456558ba66e2e616963c44cd2f183b8d22273c5e5f98e'
            and sha(OUT) == 'c79c40d1778502d744ef3be275378a5572a79828e9b61c1f471cc4cc0b7b4604',
            'unrecognized first-mount cache')
    doc = json.loads(INDEX.read_bytes())
    require(doc['size'] == v.private(CACHE/FILE).st_size == 345*MIB and
            doc['sectors']*512 == v.CAPACITY and len(doc['runs']) == 56, 'cache layout')
    return doc


def plan():
    layout, chunks = (INSTALL/k for k in ('source-layout.json', 'source-chunks.json'))
    require(sha(chunks) == '6c964507768541c77b80d50aa734dbcf8efbe5d82c70d49aeedc3b0594b354ec'
            and sha(system.OUT) == '7848e07ed43cec78c692d287484045bef2ace9e413056d06a3aafa3d7c0222ff',
            'different source disk')
    doc = json.loads(chunks.read_bytes())
    require(doc['layout_sha256'] == sha(layout) and doc['chunk_bytes'] == CHUNK, 'different source layout')
    parts = json.loads(layout.read_bytes())['partitions']
    return parts, doc['source']


def extract(fd, dest):
    parts, indexed = plan()
    first, second, third = (parts[r] for r in ('iSC', 'APFS', 'Recovery'))
    require(first['offset'] == 20480 and first['offset']+first['length'] == second['offset']
            and second['offset']+second['length'] == third['offset'], 'unexpected partition gaps')
    live, snap, name, mapping = system.inspect(fd, system.system_record()[16:48], verify_catalog=False)
    require(all((addr+1)*4096 <= COVER for _, _, addr in mapping.values()), 'uncovered System object map')
    identities = {'volume': str(UUID(bytes=live[240:256])).upper(),
                  'group': str(UUID(bytes=live[1008:1024])).upper(), 'snapshot': name[:-1].decode('ascii')}
    require(identities['volume'] != identities['group'] and live[240:256] == snap[240:256],
            'wrong System or volume group')

    runs = []
    digest = hashlib.sha256()
    next_byte = 0
    stored = 0

    def region(offset, length, expected=None, zero=False, include=True):
        nonlocal next_byte, stored
        require(offset == next_byte and not (offset % 512 or length % 512)
                and 0 < length <= CHUNK and offset+length <= v.CAPACITY, 'invalid sector span')
        next_byte += length
        if zero or include:
            data = os.pread(fd, length, offset)
            require(len(data) == length and (not expected or hashlib.sha256(data).hexdigest() == expected),
                    'changed source block')
            empty = (data == bytes(length))
            require(not zero or empty, 'zero extent changed')
            location = -1 if empty else stored//512
            if not empty:
                require(dest.write(data) == length, 'short cache write')
                digest.update(data)
                stored += length
        else:
            location = -2
        if runs and (runs[-1][2] == location < 0 or
                     runs[-1][2] >= 0 and runs[-1][2]+runs[-1][1] == location):
            runs[-1][1] += length//512
        else:
            runs.append([offset//512, length//512, location])

    region(0, first['offset'])
    for role in ('iSC', 'APFS'):
        src = indexed[role]
        begin, size = src['source_offset'], src['length']
        require((begin, size) == (parts[role]['offset'], parts[role]['length']), 'partition mismatch')
        it = iter(src['chunk_sha256'])
        for run in src['runs']:
            start = run['source_relative']
            end = start+run['length']
            require(end <= size, 'bad chunk boundaries')
            for pos in range(start, end, CHUNK):
                zero = run['zero']
                region(begin+pos, min(CHUNK, end-pos), None if zero else next(it), zero,
                       role == 'iSC' or pos < COVER)
        require(next_byte == begin+size and next(it, None) is None, 'short chunk map')
    for pos in range(0, third['length'], CHUNK):
        length = min(CHUNK, third['length']-pos)
        region(third['offset']+pos, length, include=pos < 64*MIB or pos+length > third['length']-4*MIB)
    region(next_byte, v.CAPACITY-next_byte)
    require(0 < stored < 512*MIB and len(runs) < 256 and next_byte == v.CAPACITY,
            'cache exceeds initial memory budget')
    padding = (-stored) % MIB
    require(dest.write(bytes(padding)) == padding, 'short padding')
    digest.update(bytes(padding))
    dest.flush()
    os.fsync(dest.fileno())
    return identities | {'runs': runs, 'size': stored+padding, 'padding': padding,
                         'sha256': digest.hexdigest(), 'sectors': next_byte//512}


def make():
    image = v.completed(INSTALL)
    before = fingerprint(v.private(image))
    CACHE.mkdir(mode=0o700, exist_ok=True)
    require(CACHE.resolve(strict=True) == CACHE and not os.path.lexists(INDEX) and
            not os.path.lexists(CACHE/FILE), 'existing cache')
    with tempfile.TemporaryDirectory(dir=CACHE) as tmp:
        p = Path(tmp)/FILE
        with image.open('rb') as f, p.open('xb') as out:
            require(before == fingerprint(os.fstat(f.fileno())), 'changed source image')
            info = extract(f.fileno(), out)
            require(before == fingerprint(os.fstat(f.fileno())) == fingerprint(v.private(image)), 'changed source')
        require(p.stat().st_size == info['size'] and sha(p) == info['sha256'], 'cache reread')
        p.rename(CACHE/FILE)
        v.new_record(INDEX, info)
    print('Private cache', info['size'], len(info['runs']), sha(INDEX), flush=True)
    counts = {n: sum(k*512 for _, k, offset in info['runs'] if offset == n) for n in (-1, -2)}
    record(OUT, {'build': v.BUILD, 'version': v.VERSION, 'catalog_check': sha(system.OUT),
                 'bytes': info['size'], 'data_bytes': info['size']-info['padding'],
                 'zero_bytes': counts[-1], 'unavailable_bytes': counts[-2],
                 'complete_image': False, 'contains_isc': True, 'all_system_omap_blocks_covered': True,
                 'unavailable_read': 'I/O error', 'physical_disk_written': False})


if __name__ == '__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--prepare', required=True, action='store_true')
    parser.parse_args()
    make()
