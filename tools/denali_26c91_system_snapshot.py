"""Match the closed 26C91 installation's one system snapshot to the IPSW catalog tree.

Apple File System Reference (2020-06-22), snapshot metadata, virtual object
maps and B-trees. This verifies the catalog hierarchy. File contents and a
machine's boot policy are separate checks. No physical media are opened.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import plistlib
import struct

import denali_26c91_volumes as volumes
from denali_26c91_images import BASE, PLIST, BUILD, VERSION
from denali_26c91_ipsw import sha
from denali_26c91_yoga_source import fingerprint
from denali_protection_evidence import record
from r0 import require
from sources import ROOT
from volume_auth import payload
import volume_seal as tree
from volume_seal import u64, PAGE, PHYSICAL, object_header

OUT = ROOT/'evidence/denali-26c91-system-snapshot.json'


def system_record():
    manifest = BASE/'BuildManifest.plist'
    require(sha(manifest) == PLIST, 'unexpected 26C91 manifest')
    doc = plistlib.loads(manifest.read_bytes())
    require((doc['ProductVersion'], doc['ProductBuildVersion']) == (VERSION, BUILD), 'different release')
    systems = [b['Manifest']['SystemVolume'] for b in doc['BuildIdentities']
               if b['Info']['DeviceClass'] == 'vma2macosap' and b['Info']['RestoreBehavior'] == 'Erase']
    name = '141-78788-090.dmg.aea.root_hash'
    component = BASE/'volume-metadata'/name
    require(volumes.private(component).st_size == 229, 'wrong SystemVolume size')
    raw = component.read_bytes()
    require(systems and all(s['Info']['Path'] == 'Firmware/'+name and
                            s['Digest'] == hashlib.sha384(raw).digest() for s in systems), 'wrong SystemVolume')
    return payload(raw, b'isys')


def find_snapshot(read, live, digest):
    # No guessing the startup snapshot from the current volume's live tree.
    require(u64(live, 216) == 1 and (u64(live, 56) & 0x20), 'expected one sealed system snapshot')
    ptr = u64(live, 152)
    page = read(ptr)
    object_header(page, ptr, u64(live, 16), PHYSICAL | 2, 16)
    level, rows = tree.entries(page, True, False, None, plain=True)
    require(level == 0 and len(rows) == 2 and
            struct.unpack_from('<4I', page, PAGE-40) == (82, PAGE, 0, 0) and
            struct.unpack_from('<QQ', page, PAGE-16) == (2, 1), 'unexpected snapshot metadata tree')
    (key, meta), (label, xid_bytes) = rows
    require(len(xid_bytes) == len(key) == 8 and len(meta) >= 51, 'snapshot record size')
    xid = u64(xid_bytes, 0)
    name = b'com.apple.os.update-'+digest.hex().upper().encode('ascii')+b'\0'
    require(0 < xid <= u64(live, 16) and u64(key, 0) == (1 << 60 | xid)
            and meta[48:] == struct.pack('<H', len(name))+name
            and label == struct.pack('<QH', 0xbfffffffffffffff, len(name))+name,
            'snapshot name, XID or manifest mismatch')
    sb = u64(meta, 8)
    snap = read(sb)
    require(object_header(snap, sb, xid, PHYSICAL | 13) == xid and snap[32:36] == b'APSB'
            and snap[240:256] == live[240:256] and snap[1008:1024] == live[1008:1024]
            and struct.unpack_from('<H', snap, 964)[0] == 1 and u64(snap, 56) & 0x20
            and u64(snap, 128) == u64(snap, 152) == u64(snap, 216) == 0,
            'wrong snapshot superblock')
    return snap, name


def snapshot_map(read, count, live, xid):
    # This installation has one immutable OMAP checkpoint, without any
    # tombstones or later virtual versions. Reject different layouts.
    ptr = u64(live, 128)
    omap = read(ptr)
    require(object_header(omap, ptr, u64(live, 16), PHYSICAL | 11) == xid and
            struct.unpack_from('<4I', omap, 32) == (0, 1, PHYSICAL | 2, PHYSICAL | 2)
            and u64(omap, 64) == xid, 'unexpected System OMAP')
    index = u64(omap, 56)
    page = read(index)
    require(object_header(page, index, xid, PHYSICAL | 2, 19) == xid and
            struct.unpack_from('<HHIH', page, 32) == (7, 0, 1, 0)
            and struct.unpack_from('<6IQQ', page, PAGE-40) == (16, PAGE, 8, 16, 8, 16, 1, 1),
            'snapshot map header')
    span = struct.unpack_from('<H', page, 42)[0]
    k, v = struct.unpack_from('<HH', page, 56)
    require(span >= 4 and v >= 16 and 56+span+k+8 <= PAGE-40-v and
            u64(page, 56+span+k) == xid and page[PAGE-40-v:PAGE-40-v+16] == bytes(16),
            'ambiguous OMAP snapshot')
    mapping, addresses = {}, set()
    for (oid, version), val in tree.physical_tree(read, u64(omap, 48), xid, 11).items():
        flags, n, address = struct.unpack('<IIQ', val)
        require(oid and 0 < version <= xid and oid not in mapping and flags in (0, 8) and n == PAGE and
                0 < address < count and address not in addresses, 'unusable OMAP version or alias')
        addresses.add(address)
        mapping[oid] = (version, flags, address)
    return mapping


def catalog(read, mapping, root, expected):
    # Stream records, retaining only object IDs and counters, not millions of paths.
    seen = set()
    total, previous = 0, (0, 0)

    def visit(oid, digest, expected_level=None):
        nonlocal total, previous
        require(oid in mapping and mapping[oid][1] == 8 and oid not in seen, 'missing or reused catalog node')
        seen.add(oid)
        page = read(mapping[oid][2])
        require(page[:32] == bytes(32) and hashlib.sha256(page).digest() == digest, 'snapshot catalog digest')
        level, rows = tree.entries(page, oid == root, False, expected_level)
        for key, value in rows:
            if level:
                require(len(value) == 40 and visit(root+u64(value, 0), value[8:], level-1) == key,
                        'invalid child digest or key')
            else:
                header = u64(key, 0)
                item = (header & ((1 << 60)-1), header >> 60)
                require(item[0] and item >= previous, 'catalog order')
                previous = item
                total += 1
        return rows[0][0]

    visit(root, expected)
    require((total, len(seen)) == tree.footer(read(mapping[root][2]), False)
            and seen == {oid for oid, (_, flags, _) in mapping.items() if flags == 8},
            'incomplete snapshot catalog')
    return total, len(seen)


def inspect(fd, root_hash, *, verify_catalog=True):
    sector, parts = volumes.gpt(fd)
    part = parts['APFS']
    count = part['length']//PAGE

    def read(block):
        require(0 <= block < count, 'outside installed APFS')
        return volumes.exact(fd, part['offset']+block*PAGE, PAGE)

    nx = volumes.installed_checkpoint(read, count)
    objects = tree.omap(read, nx.omap, nx.xid, count)
    pages = [tree.mapped(read, objects, oid, 13) for oid in nx.fs_oids]
    systems = [p for p in pages if struct.unpack_from('<H', p, 964)[0] == 1]
    require(sector == 512 and len(systems) == 1, 'unexpected installed system')
    live, = systems
    snap, name = find_snapshot(read, live, root_hash)
    mapping = snapshot_map(read, count, live, u64(snap, 16))
    tree.integrity(tree.mapped(read, mapping, u64(snap, 1024), 30), root_hash)
    root = u64(snap, 136)
    require(root in mapping and mapping[root][1] == 8 and
            hashlib.sha256(read(mapping[root][2])).digest() == root_hash, 'unexpected root node')
    if not verify_catalog:
        return live, snap, name, mapping
    return catalog(read, mapping, root, root_hash)


def validate(directory):
    image = volumes.completed(directory)
    before = fingerprint(volumes.private(image))
    require(sha(volumes.EVIDENCE) == '304e53d4a55aceb401a5073cc1d419a7bf151abae041d659556d891fbd0e500f'
            and volumes.inventory(directory) == json.loads((directory/'source-layout.json').read_bytes()),
            'unexpected installed disk inventory')
    with image.open('rb') as f:
        require(before == fingerprint(os.fstat(f.fileno())), 'different installed disk')
        entries, nodes = inspect(f.fileno(), system_record()[16:48])
        require(before == fingerprint(os.fstat(f.fileno())) == fingerprint(volumes.private(image)), 'disk changed')
    record(OUT, {'version': VERSION, 'build': BUILD, 'volume': 'System', 'manifest_sha256': PLIST,
                 'inventory_sha256': sha(volumes.EVIDENCE), 'tool_sha256': sha(Path(__file__)),
                 'apple_system_volume_digest_matches_manifest': True, 'snapshot_name_matches_root': True,
                 'catalog_root_matches_system_volume': True, 'catalog_nodes_hashed': nodes,
                 'catalog_records': entries, 'user_file_contents_verified': False,
                 'hardware_boot_observed': False, 'surface_write': False})


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('directory')
    os.umask(0o077)
    validate(volumes.folder(parser.parse_args().directory))
