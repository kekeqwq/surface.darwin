"""Index only the two source partitions used in Yoga's migration.

Read the complete byte ranges of the closed Apple installation. Store hashes
and zero run lengths privately, without staging another full disk or assigning
target addresses. A zero run represents logical zero bytes, never permission
to leave stale destination bytes in place.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path

import denali_26c91_volumes as volumes
from denali_26c91_apple import completed, private, new_record
from denali_26c91_ipsw import sha
from denali_protection_evidence import record
from r0 import require
from sources import ROOT

CHUNK = 2 << 20
PART = 1 << 30
ZERO = bytes(CHUNK)
OUT = ROOT/'evidence/denali-26c91-yoga-source.json'


def fingerprint(info):
    return (info.st_dev, info.st_ino, info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def scan(fd, part):
    begin, size = part['offset'], part['length']
    require(size % 4096 == begin % 4096 == 0 and 0 < begin < begin+size <= volumes.CAPACITY, 'source bounds')
    digest = hashlib.sha256()
    hashes, runs = [], []
    packed, blank = 0, 0
    for offset in range(0, size, CHUNK):
        n = min(CHUNK, size-offset)
        data = os.pread(fd, n, begin+offset)
        require(len(data) == n, 'short disk image read')
        if offset == 0:
            require(hashlib.sha256(data[:4096]).hexdigest() == part['block0_sha256'], 'wrong source')
        digest.update(data)
        zero = data == (ZERO if n == CHUNK else ZERO[:n])
        if zero:
            blank += n
        else:
            packed += n
            hashes.append(hashlib.sha256(data).hexdigest())
        if not runs or runs[-1]['zero'] != zero:
            runs.append({'zero': zero, 'source_relative': offset, 'length': 0})
        runs[-1]['length'] += n
    require(packed > 0 and packed + blank == size and sum(r['length'] for r in runs) == size and
            sum((r['length']+CHUNK-1)//CHUNK for r in runs if not r['zero']) == len(hashes),
            'incomplete source partition')
    return {'source_offset': begin, 'length': size, 'sha256': digest.hexdigest(), 'chunk_sha256': hashes,
            'runs': runs, 'payload_bytes': packed, 'zero_bytes': blank, 'parts_1gib': (packed+PART-1)//PART}


def index(directory):
    path = directory/'source-layout.json'
    require(private(path).st_size <= 65536, 'oversized source inventory')
    image = completed(directory)
    before = fingerprint(private(image))
    layout = json.loads(path.read_bytes())
    require(layout == volumes.inventory(directory), 'source inventory changed')
    result = {}
    with image.open('rb') as f:
        fd = f.fileno()
        require(before == fingerprint(os.fstat(fd)), 'different open file')
        for label in ('APFS', 'iSC'):
            print('Indexing', label, flush=True)
            result[label] = scan(fd, layout['partitions'][label])
            print(label, 'nonzero chunks occupy', result[label]['payload_bytes'], 'bytes', flush=True)
        require(before == fingerprint(os.fstat(fd)) == fingerprint(private(image)), 'file changed while indexing')
    manifest = {'layout_sha256': sha(path), 'chunk_bytes': CHUNK, 'part_limit': PART, 'source': result}
    dest = directory/'source-chunks.json'
    if os.path.lexists(dest):
        require(private(dest).st_size < 16 << 20 and json.loads(dest.read_bytes()) == manifest,
                'different existing source index')
    else:
        new_record(dest, manifest)
    # Device-specific filesystem hashes and the run list stay private.
    clean = {k: {name: v[name] for name in ('length', 'payload_bytes', 'zero_bytes', 'parts_1gib')}
             for k, v in result.items()}
    record(OUT, {'build': volumes.BUILD, 'version': volumes.VERSION, 'inventory_sha256': sha(volumes.EVIDENCE),
                 'tool_sha256': sha(Path(__file__)), 'chunk_bytes': CHUNK, 'part_limit': PART,
                 'inputs': clean, 'complete_sources_hashed': True, 'zero_fill_required': True,
                 'transfer_data_bytes': sum(p['payload_bytes'] for p in clean.values()),
                 'physical_destination_defined': False, 'usb_copy': False, 'surface_write': False})


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('directory')
    os.umask(0o077)
    index(volumes.folder(parser.parse_args().directory))
