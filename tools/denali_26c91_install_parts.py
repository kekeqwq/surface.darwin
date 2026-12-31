"""Map the indexed installer disk to FAT-size source parts. No target or media writes.

All offsets below are partition-relative. Use the original source partition
size for reconstruction even when the target device is larger. Zero ranges
are explicit and must be initialized by any future restore implementation.
"""
from dataclasses import dataclass
import hashlib
import os
import re
import sys

from denali_26c91_bootstrap import INSTALL, plan
from denali_26c91_volumes import completed, exact, private
from denali_26c91_yoga_source import CHUNK, PART, fingerprint
from denali_protection_evidence import record
from r0 import require, sha
from sources import ROOT

OUT = ROOT/'evidence/denali-26c91-install-parts.json'
LABELS = {'iSC':'ISC', 'APFS':'SYS'}


@dataclass(frozen=True)
class Extent:
    logical: int
    length: int
    filename: str | None
    packed_offset: int
    first_chunk: int


def layout(label, partition, index):
    require(label in LABELS and PART%CHUNK==0 and PART<2**32 and
            (partition['offset'],partition['length'])==(index['source_offset'],index['length']),
            'incorrect source geometry')
    extents = []
    packed = logical = chunk = 0
    sizes = {}
    for run in index['runs']:
        remaining = run['length']
        require(run['source_relative']==logical and type(run['zero']) is bool and remaining>0 and
                logical%CHUNK==0 and logical+remaining<=partition['length'] and remaining%4096==0,
                'gap or overlap in the source index')
        if run['zero']:
            extents.append(Extent(logical, remaining, None, 0, -1))
            logical += remaining
            continue
        while remaining:
            file_id, offset = divmod(packed, PART)
            name = f'{LABELS[label]}{file_id:04d}.BIN'
            size = min(remaining, PART-offset)
            require(sizes.get(name,0)==offset and size%CHUNK==0, 'invalid packed range')
            extents.append(Extent(logical, size, name, offset, chunk))
            sizes[name] = offset+size
            remaining -= size
            packed += size
            logical += size
            chunk += size//CHUNK
    require(logical==partition['length'] and packed==index['payload_bytes'] and
            logical-packed==index['zero_bytes'] and len(sizes)==index['parts_1gib'] and
            chunk==len(index['chunk_sha256']) and
            all(re.fullmatch('[0-9a-f]{64}',d) for d in index['chunk_sha256']),
            'incomplete source layout')
    return tuple(extents), sizes


def read_part(name):
    """Yield verified 2 MiB blocks from a named source part without staging a local copy."""
    parts, sources = plan()
    require(isinstance(name,str) and re.fullmatch(r'(ISC|SYS)[0-9]{4}\.BIN',name), 'bad part name')
    label, = [label for label, prefix in LABELS.items() if name.startswith(prefix)]
    part, index = parts[label], sources[label]
    extents, sizes = layout(label, part, index)
    require(name in sizes, 'unknown part')
    image = completed(INSTALL)
    before = fingerprint(private(image))
    with image.open('rb') as f:
        fd = f.fileno()
        require(fingerprint(os.fstat(fd))==before, 'wrong image')
        count = 0
        for span in extents:
            if span.filename!=name:
                continue
            require(count==span.packed_offset, 'source part discontinuity')
            for i in range(0,span.length,CHUNK):
                start = part['offset']+span.logical+i
                data = b''.join(exact(fd,start+j,1<<20) for j in range(0,CHUNK,1<<20))
                require(hashlib.sha256(data).hexdigest()==index['chunk_sha256'][span.first_chunk+i//CHUNK],
                        'source block changed')
                yield data
                count += CHUNK
        require(count==sizes[name] and fingerprint(os.fstat(fd))==before==fingerprint(private(image)),
                'incomplete or changed source')


def summary():
    parts, sources = plan()
    files = {}
    groups = {}
    for label in LABELS:
        spans, sizes = layout(label, parts[label], sources[label])
        require(not (files.keys() & sizes.keys()), 'name collision')
        files.update(sizes)
        groups[label] = {'extents':len(spans),'files':len(sizes),'bytes':sum(sizes.values()),
                         'zero_fill_bytes':sum(v.length for v in spans if v.filename is None)}
    return {'build':'26C91','version':'27.3.1','source_index_sha256':sha(INSTALL/'source-chunks.json'),
            'part_bound':PART, 'chunk_bytes':CHUNK,'partitions':groups,'payload_files':len(files),
            'payload_bytes':sum(files.values()),'largest_file_bytes':max(files.values()),
            'scope':'Source map only. No payload copied or read by this command. No target partition selected.',
            'usb_write':False,'surface_write':False}


if __name__=='__main__':
    require(sys.argv[1:]==['--record'],'only record the source layout')
    record(OUT,summary())
