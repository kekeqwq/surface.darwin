"""Read the pinned restore metadata's Berkeley DB v3 in memory and check its logical-file digests.

The volume is never mounted. These are external restore records, not APFS type-13 records or
proof that any seal was installed. Only the observed fixed 16 KiB page / three-level tree is supported.
"""
import hashlib
import struct
from collections import Counter
from itertools import pairwise

import os_startup
import restore_member
import volume_files as files
import volumes
from r0 import require

PAGE = 16384
PAGES = 8272
META = struct.pack('<6I', 0x053162, 3, PAGE, 0, 0, 32)  # <db.h> BTREEMAGIC and BTREEVERSION
SENTINEL = struct.pack('<II56x', 1, 1)


def node(page, index, leaf):
    """Check the offset table and all live allocations. Free space can contain old bytes."""
    require(len(page) == PAGE, 'short digest page')
    current, previous, following, kind, low, high = struct.unpack_from('<4IHH', page)
    require(current == index and kind == (2 if leaf else 1) and 22 <= low <= high < PAGE and low % 2 == high % 4 == 0,
            'digest DB page header')
    cells = []
    for j, (at,) in enumerate(struct.iter_unpack('<H', page[20:low])):
        require(high <= at <= PAGE-12 and not at % 4, 'digest cell offset')
        klen, field, flags = struct.unpack_from('<IIB', page, at)
        empty = not leaf and not previous and not j
        require(not flags and klen == (0 if empty else 16) and at+9+klen <= PAGE, 'digest key or overflow record')
        key = (0, 0) if empty else struct.unpack_from('<QQ', page, at+9)
        end = at+9+klen
        if leaf:
            size = 64 if key == (0, 0) else 36
            require(field == size and end+size <= PAGE, 'digest value size')
            value = bytes(page[end:end+size])
            end += size
        else:
            value = field
        cells.append((at, (end+3) & -4, key, value))
    cursor = high
    for start, end, _, _ in sorted(cells):
        require(start == cursor, 'aliased or gapped digest cells')
        cursor = end
    require(cursor == PAGE and all(a[2] < b[2] for a, b in pairwise(cells)), 'digest packing or key order')
    return previous, following, cells


def records(db):
    """Traverse only referenced pages, checking parent minima, neighbors and global leaf order."""
    require(len(db) == PAGES*PAGE and db[:PAGE] == META.ljust(PAGE, b'\0'), 'digest database version, size or metadata')
    visited = set()
    neighbors = [None]*3
    last = None
    def walk(index, depth, minimum):
        nonlocal last
        require(0 < index < PAGES and index not in visited, 'repeated or out-of-range digest page')
        visited.add(index)
        prev, nxt, entries = node(db[index*PAGE:(index+1)*PAGE], index, depth == 2)
        require((neighbors[depth] == (prev, index) if neighbors[depth] else not prev) and entries[0][2] == minimum,
                'digest neighbor or child minimum')
        neighbors[depth] = index, nxt
        for _, _, key, value in entries:
            if depth < 2:
                yield from walk(value, depth+1, key)
            elif last is None:
                require(key == (0, 0) and value == SENTINEL, 'digest sentinel')
                last = key
            else:
                require(last < key and key[0] and key[1] % files.GROUP in (0, 2, 4) and value[2] == 32 and
                        1 <= value[0] <= 4 and not value[1] and not value[-1], 'digest stream, offset or SHA-256 format')
                last = key
                yield key[0], key[1], value[0], value[3:35]
    yield from walk(1, 0, (0, 0))
    require(len(visited) == PAGES-1 and all(pair and pair[1] == 0 for pair in neighbors), 'unvisited or dangling database page')


def compare(parts, stream, logical, rows, totals):
    """Every 16 KiB group has a base record. Short final groups fitting <=3 pages also carry two tail variants."""
    require(0 < logical <= 2**31 and stream > 0, 'logical stream bounds')
    offset = 0
    for part in parts:
        require(part and len(part) == min(files.CHUNK, logical-offset), 'noncanonical logical chunk')
        for start in range(0, len(part), files.GROUP):
            group = part[start:start+files.GROUP]
            for tag in ((0, 2, 4) if len(group) <= 3*files.PAGE else (0,)):
                unit = (tag or 1)*files.PAGE
                count = (len(group)+unit-1)//unit
                row = next(rows, None)
                require(row and row[:3] == (stream, offset+tag, count), 'missing, shifted or misbound restore digest')
                digest = hashlib.sha256(group.ljust(unit*count, b'\0')).digest()
                require(row[3] == digest, 'canonical logical digest mismatch')
                totals[f'records_{unit//1024}k'] += 1
            offset += len(group)
    require(offset == logical, 'incomplete logical stream')
    totals['logical_bytes'] += offset


def data_runs(read, runs, kind, length, allocated):
    """Validate and exclude a single preallocated zero page, if present, without editing the catalog."""
    require(runs and length > 0 and allocated == sum(count for _, count in runs)*files.PAGE, 'restore stream allocation')
    if allocated == files.page_size(length):
        return runs
    start, n = runs[-1]
    require(kind == 'lzvn' and allocated == files.page_size(length)+files.PAGE and n > 0 and
            read(start+n-1) == bytes(files.PAGE), 'unexpected restore stream preallocation')
    return runs[:-1]+([(start, n-1)] if n > 1 else [])


def verify(catalog, read, owners, db):
    """Use each unique stream once, independent of directory traversal order and hard links."""
    require(owners.keys() == catalog.runs.keys() and len(set(owners.values())) == len(owners), 'incomplete stream mapping')
    decode = os_startup.decoder()
    totals = Counter()
    rows = records(db)
    for i, stream in enumerate(sorted(owners)):
        if i % 4096 == 0:
            restore_member.room(volumes.ARTIFACTS, 256 << 20)
        inode = owners[stream]
        raw, attrs = catalog.inodes[inode], catalog.attrs.get(inode, {})
        kind, actual, length, allocated, logical = files.file_info(raw, attrs, os_volume=True)
        require(actual == stream and kind in ('plain', 'lzvn'), 'wrong restore data stream')
        runs = data_runs(read, catalog.runs[stream], kind, length, allocated)
        compressed = kind == 'lzvn'
        parts = files.chunks(read, runs, length, logical, decode if compressed else None, totals, lzvn=compressed)
        compare(parts, stream, logical, rows, totals)
        totals[kind+'_streams'] += 1
    require(next(rows, None) is None, 'unconsumed restore digests')  # also completes the DB closure check
    totals['streams'] = len(owners)
    totals['hashes'] = sum(totals[f'records_{n}k'] for n in (4, 8, 16))
    return dict(totals)
