"""Read the pinned unsealed OS using its current APFS objects. Never mount it or follow a host path.

Unlike the cryptexes, this volume uses checksummed, absolute-OID catalog nodes, inline type-8
extent records and an extent-reference tree. There is no type-13 file hash or integrity object.
Field layouts: Apple File System Reference, 2020-06-22. Only accept this restore image's formats.
"""
import struct
from collections import Counter
from itertools import zip_longest

import volume_files as files
import volume_seal as tree
from r0 import require
from volume_seal import PAGE, PHYSICAL, u64

COUNT = 3538432
MASK = (1 << 60)-1
FIRM = b'com.apple.fs.firmlink'
ALT = b'com.apple.fs.altlink'
LINK = b'com.apple.fs.symlink'


def roots(read, identity):
    xid, container, oid = tree.current(read, COUNT, os_volume=True)
    volumes = tree.omap(read, container, xid, COUNT)
    require(set(volumes) == {oid} and volumes[oid][0] == xid, 'OS current volume mapping')
    volume = tree.mapped(read, volumes, oid, 13)
    require(volume[32:40] == b'APSB\0\0\0\0' and volume[240:256] == identity and len(identity) == 16 and
            struct.unpack_from('<3Q', volume, 40) == (18, 0, 1) and u64(volume, 264) == 1 and
            struct.unpack_from('<H', volume, 964) == (1,) and not any(volume[1008:1040]),
            'expected a single unsealed System, no group, integrity metadata or sealed file extent tree')
    require(struct.unpack_from('<3I', volume, 116) == (2, PHYSICAL | 2, PHYSICAL | 2) and not u64(volume, 216),
            'unexpected volume tree types or snapshots')
    snap_id = u64(volume, 152)
    snap = read(snap_id)
    tree.object_header(snap, snap_id, xid, PHYSICAL | 2, 16)
    require(struct.unpack_from('<HHIHH', snap, 32) == (3, 0, 0, 0, 64) and
            struct.unpack_from('<6IQQ', snap, PAGE-40) == (82, PAGE, 0, 0, 0, 0, 0, 1), 'nonempty snapshot tree')
    mapping = tree.omap(read, u64(volume, 128), xid, COUNT)
    require(len(mapping) == 46642 and all(not item[1] for item in mapping.values()), 'unsupported OS object map')
    return volume, mapping


def walk(read, root, xid, mapping=None):
    """Iterate a virtual file tree or physical extent-reference tree and require its full closure."""
    seen = set()
    physical = mapping is None
    records = 0
    def visit(oid, height=None, minimum=None):
        nonlocal records
        first = height is None
        require(oid not in seen and len(seen) < (3200 if physical else 47000), 'OS repeated node or tree limit')
        seen.add(oid)
        typ = 2 if first else 3
        if physical:
            page = read(oid)
            tree.object_header(page, oid, xid, PHYSICAL | typ, 15)
        else:
            require(oid in mapping, 'missing OS catalog node')
            version, flags, address = mapping[oid]
            page = read(address)
            require(not flags and version <= xid and tree.object_header(page, oid, version, typ, 14) == version,
                    'wrong OS object version or flags')
        level, rows = tree.entries(page, first, False, height, plain=True)
        require(first or rows[0][0] == minimum, 'wrong OS child minimum')
        for key, value in rows:
            if level:
                require(len(value) == 8, 'expected unsealed child link')
                yield from visit(u64(value, 0), level-1, key)
            else:
                records += 1
                require(records <= (265000 if physical else 1800000), 'OS tree record limit')
                yield key, value
        if first:
            mode, size, key_size, val_size, _, _, total, nodes = struct.unpack_from('<6IQQ', page, PAGE-40)
            require((mode, size, key_size, val_size) == (82 if physical else 66, PAGE, 0, 0) and
                    (total, nodes) == (records, len(seen)), 'OS root footer or tree count')
    yield from visit(root)
    require(physical or seen == mapping.keys(), 'unreachable OS virtual object')


def split(key):
    ident = u64(key, 0)
    return ident & MASK, ident >> 60


def name(data):
    require(len(data) > 1 and data[-1] == 0 and data[:-1] not in (b'.', b'..') and b'\0' not in data[:-1] and
            b'/' not in data, 'malformed OS name')
    return data[:-1].decode('utf-8')


def inode_name(raw):
    require(len(raw) >= 108, 'short OS inode')
    fields, used, field, flags, length = struct.unpack_from('<HHBBH', raw, 92)
    start = 96+4*fields
    require(fields in (1, 2) and (field, flags) == (4, 2) and len(raw) == start+used and
            used == ((length+7) & -8)+40*(fields-1) and (fields == 1 or raw[100:104] == b'\x08\x20\x28\0'),
            'unexpected OS inode xfields')
    return name(raw[start:start+length])


def merged(extents):
    """Only coalesce physically adjacent runs with the same owner, not adjacent file offsets."""
    end = previous = start = 0
    for at, pages, owner in extents:
        require(0 < at <= COUNT-pages and 0 < pages and owner and end <= at, 'overlapping or invalid OS extents')
        if previous and (owner != previous or at != end):
            yield start, end, previous
        if owner != previous or at != end:
            start = at
        previous, end = owner, at+pages
    if previous:
        yield start, end, previous


def references(rows):
    for key, value in rows:
        require(len(key) == 8 and len(value) == 20, 'OS physical extent size')
        block, kind = split(key)
        length, owner, refs = struct.unpack('<QQI', value)
        require(kind == 2 and length >> 60 == 1 and refs == 1, 'unexpected OS physical extent reference')
        yield block, length & MASK, owner


class Catalog:
    def __init__(self):
        self.inodes = {}
        self.dirs = {}
        self.attrs = {}
        self.runs = {}
        self.siblings = {}
        self.reverse = {}
        self.aliases = {}
        self.refs = set()
        self.kinds = Counter()

    def ingest(self, rows):
        previous = (0, 0)
        children, names = Counter(), Counter()
        offset = 0
        for key, value in rows:
            ident, kind = split(key)
            require(ident and previous <= (ident, kind), 'OS unordered catalog')
            if previous != (ident, kind):
                offset = 0
            previous = (ident, kind)
            self.kinds[kind] += 1
            if kind == 3:
                require(len(key) == 8 and len(value) >= 108 and ident not in self.inodes and u64(value, 8) == ident,
                        'invalid OS inode or private ID')
                self.inodes[ident] = value
            elif kind == 4:
                files.attribute(self.attrs, ident, key, value, extra=(FIRM, ALT))
            elif kind == 5:
                require(len(key) == 16 and len(value) >= 12 and int.from_bytes(value[8:10], 'little') == len(value)-10,
                        'OS sibling framing')
                alias = u64(key, 8)
                require(alias and alias not in self.siblings, 'duplicate sibling')
                self.siblings[alias] = (ident, u64(value, 0), name(value[10:]))
            elif kind == 6:
                require(len(key) == 8 and ident not in self.refs and value == b'\1\0\0\0', 'OS stream reference')
                self.refs.add(ident)
            elif kind == 8:
                require(len(key) == 16 and len(value) == 24 and u64(key, 8) == offset, 'OS noncontiguous extent')
                length, block, crypto = struct.unpack('<3Q', value)
                require(not crypto and 0 < length <= COUNT*PAGE-offset and not length % PAGE and
                        0 < block <= COUNT-length//PAGE, 'OS unsupported extent')
                self.runs.setdefault(ident, []).append((block, length//PAGE))
                offset += length
            elif kind == 9:
                require(len(key) >= 14 and len(value) in (18, 34) and
                        struct.unpack_from('<I', key, 8)[0] & 1023 == len(key)-12, 'OS directory entry')
                child, _, typ = struct.unpack_from('<QQH', value)
                part = name(key[12:])
                require(child and typ in (4, 8, 10) and (ident, part) not in self.dirs, 'invalid OS directory target')
                self.dirs[ident, part] = (child, typ)
                children[ident] += 1
                names[child] += 1
                if len(value) == 34:
                    alias = u64(value, 26)
                    require(typ == 8 and value[18:26] == b'\1\0\x08\0\1\2\x08\0' and alias and alias not in self.aliases,
                            'OS directory sibling ID')
                    self.aliases[alias] = (child, ident, part)
            elif kind == 12:
                require(len(key) == len(value) == 8 and ident not in self.reverse, 'OS sibling map')
                self.reverse[ident] = u64(value, 0)
            else:
                raise ValueError('unsupported OS catalog record')
        require(self.siblings == self.aliases and self.reverse == {k: v[0] for k, v in self.aliases.items()},
                'OS hard-link map disagreement')
        self.validate_names(names, children)

    def validate_names(self, names, children):
        require(self.dirs.get((1, 'root')) == (2, 4) and self.dirs.get((1, 'private-dir')) == (3, 4) and
                children[1] == 2 and self.attrs.keys() <= self.inodes.keys() == names.keys(), 'OS root or unbound record')
        for (parent, _), (inode, kind) in self.dirs.items():
            require(self.inodes[inode][81] >> 4 == kind and (parent == 1 or parent in self.inodes and
                    self.inodes[parent][81] >> 4 == 4), 'OS target type or parent')
        connected = {1}
        for inode, raw in self.inodes.items():
            kind, parent = raw[81] >> 4, u64(raw, 0)
            count = struct.unpack_from('<I', raw, 56)[0]
            require(self.dirs.get((parent, inode_name(raw))) == (inode, kind) and
                    count == (children[inode] if kind == 4 else names[inode]) and (kind == 8 or names[inode] == 1),
                    'OS parent, name or link count')
            attrs = self.attrs.get(inode, {})
            require((kind == 10) == (LINK in attrs) and (FIRM not in attrs or kind == 4) and
                    (ALT not in attrs or kind == 10) and (kind == 8 or not {files.DECMP, files.FORK}.intersection(attrs)),
                    'unexpected OS attributes')
            if kind == 10:
                link = attrs[LINK]
                require(link[:2] == b'\6\0' and len(link) >= 6 and not link[-1] and b'\0' not in link[4:-1], 'OS symlink')
            if kind == 4:
                trail = set()
                cur = inode
                while cur not in connected:
                    require(cur not in trail and len(trail) < 256, 'OS directory cycle or depth')
                    trail.add(cur)
                    cur = u64(self.inodes[cur], 0)
                connected.update(trail)

    def storage(self, read, physical):
        owners, counts = {}, Counter()
        extra = 0
        for inode, raw in self.inodes.items():
            if raw[81] >> 4 != 8:
                continue
            attrs = self.attrs.get(inode, {})
            compressed = files.DECMP in attrs
            require(bool(raw[68] & 32) == compressed, 'OS compression flag mismatch')
            if raw[92] == 1 and not compressed:
                require(files.FORK not in attrs and not u64(raw, 84), 'empty OS file with content')
                counts['empty'] += 1
                continue
            kind, stream, stored, allocated, _ = files.file_info(raw, attrs, os_volume=True)
            counts[kind] += 1
            if kind == 'inline':
                continue
            require(stream in self.runs and stream not in owners and stored > 0 and
                    (kind == 'plain') == (stream in self.refs) and (kind == 'plain') == (stream == inode),
                    'OS file stream identity or reference')
            owners[stream] = inode
            runs = self.runs[stream]
            require(allocated == sum(pages for _, pages in runs)*PAGE, 'OS stream allocation')
            if allocated != files.page_size(stored):
                # Three resource forks have one *allocated*, unused page beyond the logical end.
                last = runs[-1][0]+runs[-1][1]-1
                require(kind == 'lzvn' and allocated == files.page_size(stored)+PAGE and not any(read(last)),
                        'unexpected resource fork preallocation')
                extra += 1
        require(self.runs.keys() == owners.keys() and len(self.refs) == counts['plain'], 'unbound OS extent or stream')
        expected = sorted((block, pages, owners[stream]) for stream, runs in self.runs.items() for block, pages in runs)
        # Physical tree owners are inodes, including for a ResourceFork with a different stream ID.
        for one, other in zip_longest(merged(expected), merged(references(physical))):
            require(one == other, 'OS physical vs logical extent coverage')
        return {'regular_files': dict(counts), 'external_streams': len(owners), 'preallocated_zero_pages': extra,
                'file_extents': len(expected), 'file_extent_pages': sum(n for _, n, _ in expected)}

    def lookup(self, path, kind, *, absent=False):
        # Component-wise lookup in this in-memory catalog only, including for symlinks.
        parts = path.split('/')
        require(not parts[0] and len(parts) > 1 and all(p not in ('', '.', '..') for p in parts[1:]), 'bad OS path')
        parent = 2
        for i, part in enumerate(parts[1:], 1):
            item = self.dirs.get((parent, part))
            if i == len(parts)-1 and absent:
                require(item is None, 'unexpected OS path '+path)
                return None
            require(item and item[1] == (kind if i == len(parts)-1 else 4), 'missing OS path or wrong type: '+path)
            parent = item[0]
        return parent


def inspect(read, identity):
    volume, mapping = roots(read, identity)
    xid = u64(volume, 16)
    catalog = Catalog()
    catalog.ingest(walk(read, u64(volume, 136), xid, mapping))
    kinds = Counter(v[81] >> 4 for v in catalog.inodes.values())
    require(struct.unpack_from('<4Q', volume, 184) == (kinds[8], kinds[4]-2, kinds[10], 0), 'OS APSB inode counts')
    stats = catalog.storage(read, walk(read, u64(volume, 144), xid))
    extent_records, extent_nodes = struct.unpack_from('<QQ', read(u64(volume, 144)), PAGE-16)
    stats.update(current_xid=xid, volume_role=1, volume_group=False, snapshots=0, volume_sealed_flag=False,
                 integrity_object=False, file_hash_records=0, metadata_tree_nodes=len(mapping),
                 metadata_tree_records=sum(catalog.kinds.values()), inodes=len(catalog.inodes),
                 directory_records=len(catalog.dirs), hard_link_records=len(catalog.siblings),
                 extent_reference_nodes=extent_nodes, extent_reference_records=extent_records)
    return catalog, stats
