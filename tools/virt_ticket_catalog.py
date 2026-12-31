"""Read the current committed APFS catalog of three pinned TCG runs, without mounting.

No latest-XID search, fsck, disk input, loose name search, or authorization
inference. Use the base NXSB's active checkpoint and only live object mappings.
"""
import hashlib
import json
import os
import struct
import uuid

import apfs_checkpoint as ck
import commit
import os_catalog as cat
import virt_darwin_store as store
import volume_seal as tree
from r0 import require, sha
from sources import ROOT
from virt_ticket_loss import REFERENCE

PINS = {'darwin-ticket-tcg': '9960d03ae8617b87f794e65b4bc9cf19266aacd8af482e9dca4c127ac8e5d75d',
        'darwin-ticket-loss-tcg': '22b9bee1124025f97c3928a39a7e4e1672637513ab05944d9c90667529aed56b',
        'darwin-ticket-cut-tcg': 'a2550db537f86417a1a9d8333c93ef72ee0b2d118e26bc955b19365589279fc3'}
PAGE = commit.PAGE
NAMES = {2: (1, 'root'), 3: (1, 'private-dir'), 16: (2, 'private'),
         17: (16, 'denali-fixture'), 18: (16, 'denali-el0.saved')}


def catalog(rows, refs):
    names, inodes, extents, streams, attrs = {}, {}, {}, set(), set()
    for key, value in rows:
        oid, kind = cat.split(key)
        if kind == 9:
            require(len(value) == 18 and len(key) > 12 and
                    (struct.unpack_from('<I', key, 8)[0] & 1023) == len(key)-12, 'directory record length')
            child = tree.u64(value, 0)
            require(child in NAMES and child not in names and value[16:] == (b'\x04\0' if child < 17 else b'\x08\0'),
                    'directory type or duplicate link')
            names[child] = (oid, cat.name(key[12:]))
        elif kind == 3:
            require(oid in NAMES and len(key) == 8 and oid not in inodes and tree.u64(value, 8) == oid and
                    (int.from_bytes(value[80:82], 'little') >> 12) == (4 if oid < 17 else 8), 'unexpected inode')
            inodes[oid] = (tree.u64(value, 0), cat.inode_name(value))
            if oid >= 17:
                require(value[92:94] == b'\x02\0' and struct.unpack_from('<QQ', value, len(value)-40) ==
                        (16 if oid == 17 else PAGE, PAGE), 'file stream geometry')
        elif kind == 4:
            # The only xattr in the fixed fixture. Do not emit its payload.
            require(oid in (2, 16, 17) and oid not in attrs and key[8:] == b'\x15\0com.apple.provenance\0' and
                    len(value) == 15 and value[:4] == b'\x02\0\x0b\0', 'unexpected fixture attribute')
            attrs.add(oid)
        elif kind == 6:
            require(oid not in streams and len(key) == 8 and value == b'\x01\0\0\0', 'unexpected stream refcount')
            streams.add(oid)
        else:
            require(kind == 8 and len(key) == 16 and not tree.u64(key, 8) and len(value) == 24 and
                    oid not in extents, 'expected single inline extent')
            length, block, crypto = struct.unpack('<QQQ', value)
            require(length == PAGE and not crypto, 'not a single plain page')
            extents[oid] = block
    saved = 18 in names
    expect_names = {k: v for k, v in NAMES.items() if saved or k != 18}
    expect_pages = {17: 165, 18: 176} if saved else {17: 165}
    require(names == inodes == expect_names and attrs == {2, 16, 17} and streams == extents.keys() and
            extents == expect_pages and refs == [(block, 1, oid) for oid, block in expect_pages.items()],
            'live name, inode, stream and physical ownership disagree')
    return saved


def view(seed, raw):
    require(len(seed) == commit.SIZE and len(raw) == commit.SECTORS*512, 'wrong sample sizes')
    baseline = commit.fresh()
    require(raw[:commit.START] == baseline[:commit.START] and raw[commit.END:] == baseline[commit.END:],
            'GPT or outside-window changes')
    start = commit.START
    bits = int.from_bytes(raw[start+PAGE:start+2*PAGE], 'little')
    require(0 < bits < 1 << commit.PAGES and raw[start:start+PAGE] ==
            commit.store_header(hashlib.sha256(seed).digest()), 'invalid overlay header or bitmap')
    image = bytearray(seed)
    for i in range(commit.PAGES):
        at = start+(i+2)*PAGE
        block = raw[at:at+PAGE]
        if bits >> i & 1:
            image[i*PAGE:(i+1)*PAGE] = block
        else:
            require(not any(block), 'unadvertised data in the overlay')
    return bytes(image), bits


def current(image):
    def read(i):
        require(0 <= i < commit.PAGES, 'APFS page outside test image')
        return image[i*PAGE:(i+1)*PAGE]
    return mapped_catalog(read, *ck.checkpoint(read, commit.PAGES))


def next_pair(image):
    """Check only the fixed pair written in the barrier experiment, not mount selection."""
    def read(i):
        require(0 <= i < commit.PAGES, 'APFS page outside fixture')
        return image[i*PAGE:(i+1)*PAGE]
    base, _ = ck.checkpoint(read, commit.PAGES)
    candidate = ck.parse_nx(read(2), commit.PAGES)
    require(base.xid == 4 and base.descriptors == (1, 8, 6, 2) and base.data == (9, 124, 10, 4)
            and candidate.identity == base.identity and candidate.xid == 5 and
            candidate.descriptors == (1, 8, 0, 2) and candidate.data == (9, 124, 14, 4)
            and candidate.omap == 182, 'not the next descriptor pair in the fixed ring')
    return mapped_catalog(read, *ck.checkpoint_objects(read, commit.PAGES, candidate))


def mapped_catalog(read, nx, info):
    """Resolve one checked graph without deciding which checkpoint a mount will select."""
    require(nx.fs_oids == (1026,) and info['descriptor_blocks'] == 2, 'unexpected test volume count')
    root = tree.omap(read, nx.omap, nx.xid, commit.PAGES)
    require(set(root) == {1026} and root[1026][0] == nx.xid, 'stale volume mapping')
    volume = tree.mapped(read, root, 1026, 13)
    require(volume[32:40] == b'APSB\0\0\0\0' and volume[240:256] == uuid.UUID('88BC445E-AF71-4DF7-914C-7F987CAB8CA5').bytes
            and struct.unpack_from('<3Q', volume, 40) == (2, 0, 1) and not tree.u64(volume, 216)
            and volume[964:966] == b'\0\0' and tree.u64(volume, 136) == 1028, 'unexpected APFS volume')
    mapping = tree.omap(read, tree.u64(volume, 128), nx.xid, commit.PAGES)
    require(set(mapping) == {1028}, 'not a single catalog leaf')
    rows = list(cat.walk(read, 1028, nx.xid, mapping))
    refs = list(cat.references(cat.walk(read, tree.u64(volume, 144), nx.xid)))
    saved = catalog(rows, refs)
    require(len(rows) == 13+4*saved and struct.unpack_from('<5Q', volume, 184) == (1+saved, 1, 0, 0, 0),
            'APSB file or catalog record count mismatch')
    return {'xid': nx.xid, 'catalog_xid': mapping[1028][0], 'catalog_page': mapping[1028][2],
            'records': len(rows), 'saved': saved, 'temporary': False, 'extents': [list(r) for r in refs]}


def audit():
    require(os.geteuid() and REFERENCE.resolve() == REFERENCE, 'private fixture only')
    seed = commit.inputs(REFERENCE)
    require(hashlib.sha256(seed).hexdigest() == 'b51ff12469102cffd09d35fa8dd87ca5ebd280f1eec24d5085ab03e50f3e923d',
            'wrong APFS fixture')
    results = {'seed': current(seed)}
    for key, pin in PINS.items():
        source = ROOT/'evidence'/(key+'.json')
        require(sha(source) == pin, 'reference changed')
        meta = json.loads(source.read_text())
        d = ROOT/meta['ledger']
        require(d.parent == REFERENCE and d.resolve() == d and sha(d/'verified.json') == meta['verified_sha256'] and
                json.loads((d/'verified.json').read_text()) == meta['results'], 'unexpected run')
        warm = key == 'darwin-ticket-tcg'
        for case, result in meta['results']['boots'].items():
            p = d/(case+'.zlib') if warm else d/case/'snapshot.zlib'
            pin = meta['results']['logs'][p.name] if warm else result['logs'][p.name]
            require(p.resolve() == p and sha(p) == pin, 'snapshot identity')
            raw = store.read_snapshot(p)
            require(hashlib.sha256(raw).hexdigest() == result['output'], 'snapshot contents')
            image, bits = view(seed, raw)
            name = case if warm else ('cut-' if 'cut' in key else 'loss-')+case
            row = current(image)
            require(bits >> 176 & 1 and bits >> 165 & 1 and seed[176*PAGE:177*PAGE] == bytes(PAGE) and
                    image[165*PAGE:166*PAGE] == seed[165*PAGE:166*PAGE].replace(b'Denali-Memory-1\n', commit.MARKER) and
                    any(image[176*PAGE:177*PAGE]), 'marker or residual data missing')
            if name.startswith('cut-'):
                require(row == results['seed'] and bits == (1 << 165 | 1 << 176), 'unexpected post-cut metadata')
            results[name] = row | {'overlay_pages': bits.bit_count(), 'user_bytes_present': True}
    require([results[k]['xid'] for k in ('seed', 'create', 'reopen', 'drop', 'empty')] == [4, 6, 8, 10, 11] and
            results['loss-create'] == results['loss-bad-claim'] == results['create'] and
            results['cut-create'] == results['cut-bad-claim'] and
            {k for k, row in results.items() if row['saved']} == {'create', 'reopen', 'loss-create', 'loss-bad-claim'},
            'unexpected live file history')
    return {'sources': PINS, 'current': results, 'mounted': False, 'authorization_verified': False}


if __name__ == '__main__':
    print(json.dumps(audit(), indent=2, sort_keys=True))
