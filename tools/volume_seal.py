"""Read the two pinned raw cryptex images without mounting. Verify metadata trees, not Apple personalization.

On-disk fields: Apple File System Reference (2020-06-22), Object Maps, B-Trees and Sealed Volumes.
Deliberately limited to these single-volume, single-version maps. No repair or fallback to historical roots.
"""
import hashlib
import os
import re
import struct
from itertools import pairwise

import apfs
import volume_files
from r0 import require

PAGE = 4096
PHYSICAL = 0x40000000
PATHS = {'App': 'System/Applications/Safari.app/Contents/Info.plist',
         'SystemOS': 'System/Library/Frameworks/JavaScriptCore.framework/Versions/A/Resources/Info.plist'}


def u64(page, offset):
    return struct.unpack_from('<Q', page, offset)[0]


def object_header(page, oid, limit, kind, subtype=0):
    require(len(page) == PAGE and page[:8] == apfs.checksum(page), 'object checksum')
    actual, xid, typ, sub = struct.unpack_from('<QQII', page, 8)
    require(oid and actual == oid and 0 < xid <= limit and (typ, sub) == (kind, subtype), 'object ID, version or kind')
    return xid


def current(read, count, *, os_volume=False):
    nx = read(0)
    xid = object_header(nx, 1, (1 << 64)-1, 0x80000001)
    require(nx[32:36] == b'NXSB' and struct.unpack_from('<IQ', nx, 36) == (PAGE, count), 'raw NXSB size')
    capacity, _, base, _, following, _, first, length = struct.unpack_from('<IIQQIIII', nx, 104)
    # The OS has a separate, larger ring. Do not widen the cryptex parser's accepted geometry.
    geometry = (count == 3538432 and capacity == 96) if os_volume else 2 <= capacity <= 64
    require(geometry and 0 < base <= count-capacity and 0 <= first < capacity and length == 2 and
            (first+length) % capacity == following, 'NXSB descriptor geometry')
    index = base+first
    mapping = read(index)
    require(object_header(mapping, index, xid, PHYSICAL | 12) == xid and struct.unpack_from('<I', mapping, 32)[0] == 1,
            'missing last checkpoint map')
    end = base+(following-1) % capacity
    latest = read(end)
    require(object_header(latest, 1, xid, 0x80000001) == xid and nx[8:984] == latest[8:984] and nx[992:] == latest[992:]
            and u64(nx, 984) == u64(latest, 984)+3, 'unexpected base/active checkpoint difference')
    for i in range(base, base+capacity):
        candidate = read(i)
        if candidate[32:36] == b'NXSB':
            seen = object_header(candidate, 1, xid, 0x80000001)
            require((seen == xid) == (i == end) and candidate[36:48] == nx[36:48] and candidate[72:88] == nx[72:88],
                    'ambiguous checkpoint or different container in ring')
    maximum, = struct.unpack_from('<I', latest, 180)
    require(1 <= maximum <= 100 and any(nx[72:88]) and u64(latest, 184) and not any(latest[192:184+8*maximum]),
            'expected a single APFS volume')
    return xid, u64(latest, 160), u64(latest, 184)


def entries(page, root, fixed, expected_level, *, plain=False):
    """Validate node flags, table of contents and disjoint, nonempty key/value allocations."""
    require(len(page) == PAGE, 'short APFS node')
    page = bytes(page)  # keep immutable key slices even for bytearray fixtures
    flags, level, count, offset, span = struct.unpack_from('<HHIHH', page, 32)
    require(not (plain and fixed), 'incompatible node formats')
    want = int(root) | (2 if level == 0 else 0) | (4 if fixed else 0 if plain else 0x18)
    width = 4 if fixed else 8
    start, end = 56+span, PAGE-40*int(root)
    require(flags == want and level <= 6 and (expected_level is None or expected_level == level) and
            not offset and 0 < count*width <= span and not span % width and start < end, 'B-tree node flags, level or TOC')
    areas, rows = [], []
    for i in range(count):
        pos = 56+i*width
        if fixed:
            k, v = struct.unpack_from('<HH', page, pos)
            nk, nv = 16, 8 if level else 16
        else:
            k, nk, v, nv = struct.unpack_from('<4H', page, pos)
        ks, vs = start+k, end-v
        require(8 <= nk and ks+nk <= end and nv and start <= vs and nv <= v, 'key/value outside node')
        areas.extend(((ks, ks+nk), (vs, vs+nv)))
        rows.append((page[ks:ks+nk], page[vs:vs+nv]))
    areas.sort()
    require(all(a[1] <= b[0] for a, b in pairwise(areas)), 'overlapping B-tree fields')
    return level, rows


def footer(page, fixed):
    flags, size, klen, vlen, _, _, records, nodes = struct.unpack_from('<6IQQ', page, PAGE-40)
    require((flags, size, klen, vlen) == ((18, PAGE, 16, 16) if fixed else (0x1c2, PAGE, 0, 0)) and records and nodes,
            'B-tree footer mode')
    return records, nodes


def physical_tree(read, root, xid, subtype):
    seen, leaves = set(), {}
    def visit(index, expected=None):
        require(index and index not in seen and len(seen) < 1024, 'physical B-tree cycle or size')
        seen.add(index)
        page = read(index)
        object_header(page, index, xid, PHYSICAL | (2 if index == root else 3), subtype)
        level, rows = entries(page, index == root, True, expected)
        first = last = None
        for raw, value in rows:
            key = struct.unpack('<QQ', raw)
            require(last is None or last < key, 'unordered physical B-tree')
            if first is None:
                first = key
            if level:
                low, last = visit(u64(value, 0), level-1)
                require(low == key, 'wrong physical child minimum')
            else:
                leaves[key] = value
                last = key
        return first, last
    visit(root)
    require(footer(read(root), True) == (len(leaves), len(seen)), 'physical B-tree cardinality')
    return leaves


def omap(read, index, xid, count):
    page = read(index)
    actual = object_header(page, index, xid, PHYSICAL | 11)
    flags, snapshots, tree_kind = struct.unpack_from('<III', page, 32)
    require(flags in (0, 1) and snapshots == 0 and tree_kind == PHYSICAL | 2, 'unsupported object map')
    result, addresses = {}, set()
    for (oid, version), value in physical_tree(read, u64(page, 48), actual, 11).items():
        flags, size, address = struct.unpack('<IIQ', value)
        require(oid and oid not in result and 0 < version <= actual and flags in (0, 8) and size == PAGE and
                0 < address < count and address not in addresses, 'unexpected object version, alias, size or flags')
        result[oid] = (version, flags, address)
        addresses.add(address)
    return result


def mapped(read, mapping, oid, kind):
    require(oid in mapping, 'virtual object missing')
    version, flags, address = mapping[oid]
    page = read(address)
    require(not flags and object_header(page, oid, version, kind) == version, 'unmatched object version')
    return page


def integrity(meta, expected):
    version, flags, kind, offset, broken = struct.unpack_from('<4IQ', meta, 32)
    require((version, flags, kind, broken) == (2, 0, 1, 0) and 128 <= offset <= PAGE-32 and
            len(expected) == 32 and any(expected) and meta[offset:offset+32] == expected, 'volume integrity root mismatch')


def catalog(read, mapping, root, expected):
    """Hash the complete metadata tree, following each parent digest and relative child OID exactly once."""
    seen, directories, files = set(), {}, volume_files.Contents()
    records, previous = 0, (0, 0)
    siblings = set()
    def visit(oid, digest, height=None):
        nonlocal records, previous
        require(oid in mapping and oid not in seen and mapping[oid][1] == 8, 'missing or repeated headerless node')
        seen.add(oid)
        page = read(mapping[oid][2])
        require(page[:32] == bytes(32) and hashlib.sha256(page).digest() == digest, 'catalog node hash mismatch')
        level, rows = entries(page, oid == root, False, height)
        for key, value in rows:
            if level:
                require(len(value) == 40 and visit(root+u64(value, 0), value[8:], level-1) == key, 'hashed child or minimum')
                continue
            records += 1
            header = u64(key, 0)
            ident, kind = header & ((1 << 60)-1), header >> 60
            require(ident and (ident, kind) >= previous and records <= 510000, 'catalog order or size')
            if previous != (ident, kind):
                previous = (ident, kind)
                siblings.clear()
            if kind != 13:  # file-info offsets are separately checked for exact continuity
                require(key not in siblings, 'duplicate catalog key')
                siblings.add(key)
            files.add(kind, ident, key, value)
            if kind == 9:
                require(len(key) >= 14 and len(value) >= 18 and struct.unpack_from('<I', key, 8)[0] & 1023 == len(key)-12 and
                        not key[-1] and b'\0' not in key[12:-1], 'catalog directory record')
                name = key[12:-1].decode('utf-8')
                require('/' not in name and (ident, name) not in directories, 'duplicate or malformed directory name')
                directories[ident, name] = (u64(value, 0), value[16] & 15)
        return rows[0][0]
    visit(root, expected)
    require(footer(read(mapping[root][2]), False) == (records, len(seen)) and seen == {k for k, v in mapping.items() if v[1] == 8},
            'unreachable or missing catalog nodes')
    return directories, files, {'metadata_tree_nodes': len(seen), 'metadata_tree_records': records,
                                'inodes': len(files.inodes), 'directory_records': len(directories)}


def paths(directories, label):
    def find(path, directory=False):
        current = 2
        parts = path.split('/')
        for i, part in enumerate(parts):
            current, kind = directories.get((current, part), (None, None))
            require(current and kind == (4 if directory or i+1 < len(parts) else 8), 'missing catalog path: '+path)
        return current
    path = PATHS[label]
    sample, cache = find(path), None
    report = {'regular_file': '/'+path}
    if label == 'SystemOS':
        folder = find('System/Library/dyld', True)
        names = {n for (parent, n), (_, kind) in directories.items() if parent == folder and kind == 8}
        prefix = volume_files.CACHE
        cache = find('System/Library/dyld/'+prefix)
        numbers = {int(m[1]) for name in names if (m := re.fullmatch(prefix+r'\.(\d{2})(?:\.dyld(?:data|readonly|linkedit))?', name))}
        require(len(names) == 84 and numbers == set(range(1, 82)) and {prefix, prefix+'.atlas', prefix+'.map'} <= names,
                'unexpected SystemOS shared cache set')
        require((find('System/Library', True), 'Caches') not in directories, 'review old cache path')
        report.update(cache_directory='/System/Library/dyld', arm64e_numbered_parts=len(numbers), cache_regular_files=len(names),
                      old_cache_directory_present=False)
    return report, sample, cache


def page_reader(file, table):
    count = len(table)//32
    def read(index):
        require(0 <= index < count, 'outside authenticated raw image')
        page = os.pread(file.fileno(), PAGE, index*PAGE)
        require(len(page) == PAGE and hashlib.sha256(page).digest() == table[32*index:32*index+32], 'changed image page')
        return page
    return read


def verified_catalog(file, table, label, identity, expected):
    """Return the catalog only after its full tree and all logical hash records have been checked."""
    require(label in PATHS and 0 < len(table) <= 712192*32 and len(table) % 32 == 0, 'unsupported cryptex')
    count = len(table)//32
    read = page_reader(file, table)
    xid, container, oid = current(read, count)
    volumes = omap(read, container, xid, count)
    require(set(volumes) == {oid} and volumes[oid][0] == xid, 'current volume object')
    volume = mapped(read, volumes, oid, 13)
    require(volume[32:40] == b'APSB\0\0\0\0' and volume[240:256] == identity and u64(volume, 56) & 32 and
            volume[964:966] == bytes(2) and not any(volume[1008:1024]), 'wrong volume UUID, role, group or seal flag')
    objects = omap(read, u64(volume, 128), xid, count)
    meta = mapped(read, objects, u64(volume, 1024), 30)
    integrity(meta, expected)
    require(sum(v[1] == 0 for v in objects.values()) == 1, 'additional unexamined virtual object')
    extents = physical_tree(read, u64(volume, 1032), xid, 31)
    directories, files, report = catalog(read, objects, u64(volume, 136), expected)
    tree, sample, cache = paths(directories, label)
    content = files.verify(read, extents, count, directories, sample, cache)
    report.update(tree, current_xid=xid, integrity_xid=u64(meta, 16), volume_sealed_flag=True,
                  integrity_matches_im4p=True, extent_records=len(extents), volume_role=0, volume_group=False,
                  file_info=content, personalized_seal_verified=False)
    return report, directories, files, extents


def inspect_image(file, table, label, identity, expected, *, file_records=None):
    report, directories, files, _ = verified_catalog(file, table, label, identity, expected)
    if file_records is not None:
        require(label == 'SystemOS' and not file_records, 'only the two verified SystemOS samples')
        _, sample, cache = paths(directories, label)
        for inode in (cache, sample):
            _, stream, _, _, logical = volume_files.file_info(files.inodes[inode], files.attrs[inode])
            file_records.append((logical, bytes(files.hashes[stream])))
    return report
