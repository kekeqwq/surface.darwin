"""Small synthetic structures only. No IPSW, execution, device, signature creation or host mount."""
import hashlib
import plistlib
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import apfs
import cryptex
import os_catalog as catalog
import os_codes as codes
import os_startup as startup
import volume_files as files
import volume_seal as seal
import volumes

PAGE = 4096


def sha(raw):
    return hashlib.sha256(raw).digest()


def change(data, index):
    return data[:index]+bytes([data[index] ^ 1])+data[index+1:]


def node(root, key, value):
    page = bytearray(PAGE)
    flags, end = (1, PAGE-40) if root else (2, PAGE)
    struct.pack_into('<QQIIHHIHH', page, 8, 44 if root else 46, 4, 2 if root else 3, 14, flags, int(root), 1, 0, 8)
    struct.pack_into('<4H', page, 56, 0, len(key), len(value), len(value))
    page[64:64+len(key)] = key
    page[end-len(value):end] = value
    if root:
        struct.pack_into('<6IQQ', page, end, 66, PAGE, 0, 0, 8, 8, 1, 2)
    return page


class Tree(unittest.TestCase):
    def test_virtual_nodes_have_real_headers_and_absolute_children(self):
        key = struct.pack('<Q', 2 | 3 << 60)
        root = node(True, key, struct.pack('<Q', 46))
        leaf = node(False, key, b'example!')
        mapping = {44: (4, 0, 6), 46: (4, 0, 7)}
        def walk(parent=root, child=leaf, objects=mapping):
            def read(index):
                page = {6: parent, 7: child}[index]
                return apfs.checksum(page)+bytes(page[8:])
            return list(catalog.walk(read, 44, 6, objects))
        self.assertEqual(walk(), [(key, b'example!')])
        for at in (8, 16, 24, 28, 32, 34, 56, 64, PAGE-48, PAGE-40, PAGE-8):
            with self.assertRaises(ValueError):
                walk(parent=change(root, at))
        with self.assertRaises(ValueError):
            walk(objects={**mapping, 100: (3, 0, 1)})
        with self.assertRaises(ValueError):
            walk(objects={**mapping, 46: (5, 0, 7)})
        with self.assertRaises(ValueError):
            walk(child=change(leaf, 64))
        with self.assertRaises(ValueError):
            seal.entries(leaf, False, False, 0)
        with self.assertRaises(ValueError):
            walk(parent=node(True, key, struct.pack('<Q', 44)))

    def test_bound_ring_is_not_a_general_relaxation(self):
        nx = bytearray(PAGE)
        struct.pack_into('<QQII4sIQ', nx, 8, 1, 3, 0x80000001, 0, b'NXSB', PAGE, catalog.COUNT)
        struct.pack_into('<IIQQIIII', nx, 104, 96, 1, 10, 2, 2, 0, 0, 2)
        nx[:8] = apfs.checksum(nx)
        with self.assertRaisesRegex(ValueError, 'geometry'):
            seal.current(lambda _: nx, catalog.COUNT)
        with self.assertRaisesRegex(ValueError, 'object ID'):
            seal.current(lambda _: nx, catalog.COUNT, os_volume=True)
        nx[104] = 95
        nx[:8] = apfs.checksum(nx)
        with self.assertRaisesRegex(ValueError, 'geometry'):
            seal.current(lambda _: nx, catalog.COUNT, os_volume=True)

    def test_extent_reference_and_coalescing(self):
        def ref(start, length, owner):
            return struct.pack('<Q', 2 << 60 | start), struct.pack('<QQI', 1 << 60 | length, owner, 1)
        expected = [(2, 5, 44), (5, 6, 45), (7, 9, 45)]
        rows = [ref(2, 2, 44), ref(4, 1, 44), ref(5, 1, 45), ref(7, 2, 45)]
        self.assertEqual(list(catalog.merged(catalog.references(rows))), expected)
        for row in (ref(8, 1, 45), ref(catalog.COUNT, 1, 45), ref(10, 0, 45), ref(10, 1, 0),
                    (rows[0][0], change(rows[0][1], 16)), (rows[0][0][:-1], rows[0][1])):
            with self.assertRaises(ValueError):
                list(catalog.merged(catalog.references([*rows, row])))

    def test_ownership_and_allocated_zero_padding(self):
        db = catalog.Catalog()
        inode = bytearray(108)
        struct.pack_into('<Q', inode, 8, 19)
        inode[68], inode[81] = 32, 0x80
        struct.pack_into('<QHHBBH', inode, 84, 8, 1, 8, 4, 2, 2)
        inode[100] = 65
        self.assertEqual(catalog.inode_name(inode), 'A')
        db.inodes[19] = inode
        db.attrs[19] = {files.DECMP: struct.pack('<HH4sIQ', 2, 16, b'fpmc', 8, 8),
                        files.FORK: struct.pack('<HH3Q24x', 1, 48, 20, 15, 2*PAGE)}
        with self.assertRaises(ValueError):
            files.file_info(inode, db.attrs[19])  # cryptexes require type 14
        db.runs[20] = [(7, 2)]
        def check(owner=19, spare=bytes(PAGE)):
            rows = [(struct.pack('<Q', 2 << 60 | 7), struct.pack('<QQI', 1 << 60 | 2, owner, 1))]
            return db.storage({8: spare}.__getitem__, rows)
        self.assertEqual(check()['preallocated_zero_pages'], 1)
        with self.assertRaisesRegex(ValueError, 'coverage'):
            check(20)  # a fork stream is not the inode owner
        with self.assertRaisesRegex(ValueError, 'preallocation'):
            check(spare=change(bytes(PAGE), 12))
        db.runs[22] = [(9, 1)]
        with self.assertRaisesRegex(ValueError, 'unbound'):
            check()

    def test_malformed_records_and_no_path_escape(self):
        db = catalog.Catalog()
        db.dirs = {(2, 'Users'): (7, 4), (7, 'sub'): (9, 10)}
        self.assertEqual(db.lookup('/Users/sub', 10), 9)
        self.assertIsNone(db.lookup('/Users/absent', 8, absent=True))
        for path in ('', 'Users', '/', '/Users//sub', '/Users/sub/', '/Users/sub/file', '/Users/../etc'):
            with self.assertRaises(ValueError):
                db.lookup(path, 8, absent=True)
        for raw in (b'', b'\0', b'a/b\0', b'..\0', b'truncated', b'a\0b\0'):
            with self.assertRaises(ValueError):
                catalog.name(raw)
        for tag in (3, 4, 5, 6, 8, 9, 12, 13):
            with self.assertRaises(ValueError):
                catalog.Catalog().ingest([(struct.pack('<Q', tag << 60 | 3), b'')])
        with self.assertRaisesRegex(ValueError, 'hard-link'):
            catalog.Catalog().ingest([(struct.pack('<Q', 12 << 60 | 4), struct.pack('<Q', 10))])

    def test_firmlink_sources_and_template_targets(self):
        db = catalog.Catalog()
        db.dirs = {(2, 'System'): (4, 4), (4, 'Library'): (5, 4), (5, 'Templates'): (6, 4), (6, 'Data'): (7, 4)}
        data = b'/AppleInternal\tAppleInternal\n'
        for i, n in enumerate(['private', *(f'Item{j}' for j in range(17))]):
            db.dirs[2, n] = (i+10, 4)
            db.dirs[7, n] = (i+110, 4)
            db.attrs[i+10] = {catalog.FIRM: struct.pack('<HH', 2, len(n)+1)+n.encode()+b'\0'}
            data += f'/{n}\t{n}\n'.encode()
        self.assertEqual(startup.firmlinks(db, data)['matched_source_attribute_and_template'], 18)
        for bad in (data[:-1], data*2, data.replace(b'/private', b'/other'), data+b'/a\t/b\n', data+b'/..\t..\n'):
            with self.assertRaises(ValueError):
                startup.firmlinks(db, bad)
        db.dirs[7, 'private'] = (110, 10)
        with self.assertRaises(ValueError):
            startup.firmlinks(db, data)

    def test_policies_do_not_replace_or_cross_domains(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(volumes, 'ARTIFACTS', Path(tmp).resolve()), \
                patch.object(cryptex.archive, 'room'):
            d = volumes.ARTIFACTS/'test'
            d.mkdir()
            for filename, os_mode in [('OS.manifest', False), ('SystemOS.manifest', True), ('../OS.vroot', True)]:
                with self.assertRaises(ValueError):
                    cryptex.policies(d, {filename: b'data'}, True, os_volume=os_mode)
            artifacts = {'OS.vroot': b'table', 'OS.manifest': b'header-table'}
            cryptex.policies(d, artifacts, True, os_volume=True)
            cryptex.policies(d, artifacts, False, os_volume=True)
            with self.assertRaises(ValueError):
                cryptex.policies(d, {'OS.vroot': b'other'}, True, os_volume=True)
            self.assertEqual((volumes.ARTIFACTS/'OS.vroot').read_bytes(), b'table')


class Startup(unittest.TestCase):
    def test_literal_fork_tags_are_not_interchangeable(self):
        data = struct.pack('<II', 8, 12)+b'\6abc'
        def parts(typ):
            return list(files.chunks(lambda _: data.ljust(PAGE, b'\0'), [(1, 1)], len(data), 3, lambda *_: b'', lzvn=typ))
        self.assertEqual(parts(True), [b'abc'])
        with self.assertRaises(ValueError):
            parts(False)
        data = data[:8]+b'\xffabc'
        self.assertEqual(parts(False), [b'abc'])
        with self.assertRaises(ValueError):
            parts(True)

    def test_lzvn_framing_requires_exactly_one_valid_result(self):
        eos = b'\x06'+bytes(7)
        raw = b'abc'+eos+b'd'+eos+b'tail'
        good = struct.pack('<4sII', b'bvxn', 3, 20)+raw[:20]+b'bvx$'
        self.assertEqual(startup.lzvn_chunk(raw, 3, lambda p: b'xyz' if p == good else b''), b'xyz')
        for response in (b'', b'x', b'xyz', b'xxxx'):
            with self.assertRaises(ValueError):
                startup.lzvn_chunk(raw, 3, lambda _, data=response: data)
        for bad in (b'missing!', b'\x06'+raw, raw*9, b'!'*65536+raw):
            with self.assertRaises(ValueError):
                startup.lzvn_chunk(bad, 3, lambda _: b'')

    def test_universal_architecture_and_bounds(self):
        buf = bytearray(codes.PAGE*2+32)
        struct.pack_into('>II', buf, 0, 0xcafebabe, 2)
        for i, st in enumerate((codes.ARM64E, 0x8000000c)):
            at = (i+1)*codes.PAGE
            struct.pack_into('>5I', buf, 8+20*i, codes.ARM, st, at, 32, 14)
            struct.pack_into('<4I', buf, at, 0xfeedfacf, codes.ARM, st, 2)
        self.assertEqual(codes.arm64e(buf, False), buf[codes.PAGE:codes.PAGE+32])
        for pos in (0, 7, 12, 16, 27, 39, codes.PAGE+8, codes.PAGE*2+12):
            with self.assertRaises(ValueError):
                codes.arm64e(change(buf, pos), False)
        with self.assertRaises(ValueError):
            codes.arm64e(buf, True)

    def test_cache_version_order_and_type(self):
        entry = struct.pack('<20s4B', b'a', 2, 0, 1, 0)
        raw = struct.pack('<I16xI', 2, 2)+entry+b'b'+entry[1:]
        self.assertEqual(codes.static_entries(raw)[entry[:20]], 2)
        for bad in (change(raw, 0), raw[:-1], change(raw, 44), change(raw, 47), raw[:48]+entry, raw[:24]+raw[48:]+entry):
            with self.assertRaises(ValueError):
                codes.static_entries(bad)

    def test_superblob_indices_and_coverage(self):
        data = struct.pack('>3I', 0xfade0cc0, 60, 3)
        data += b''.join(struct.pack('>2I', slot, 36+8*i) for i, slot in enumerate((0, 2, 65536)))
        data += b''.join(struct.pack('>2I', codes.TYPES[slot], 8) for slot in (0, 2, 65536))
        self.assertEqual(set(codes.blobs(data)), {0, 2, 65536})
        for pos in (0, 7, 11, 15, 19, 26, 35, 36, 52, 59):
            with self.assertRaises(ValueError):
                codes.blobs(change(data, pos))

    def test_code_slots_and_original_cache_membership(self):
        identifier = b'com.apple.synthetic\0'
        info = plistlib.dumps({'CFBundleIdentifier': 'com.apple.synthetic'})+b'\0'
        code = bytes(codes.PAGE)+b'last'
        parts = {1: info, 2: b'requirements'}
        off = 88+len(identifier)+64
        hdr = struct.pack('>9I4B48x', codes.TYPES[0], off+64, 0x20400, 0, off, 88, 2, 2, len(code), 32, 2, 27, 14)
        cd = hdr+identifier+sha(parts[2])+sha(info)+sha(code[:-4])+sha(code[-4:])
        cache = {sha(cd)[:20]: 2}
        self.assertEqual(codes.check_directory(code, cd, parts, cache)['arm64e_code_pages'], 2)
        for bad, slots, trust in [(change(code, 0), parts, cache), (change(code, len(code)-1), parts, cache),
                                  (code, {1: info[:-1], 2: parts[2]}, cache), (code, parts, {}), (code, parts, {sha(cd)[:20]: 1})]:
            with self.assertRaises(ValueError):
                codes.check_directory(bad, cd, slots, trust)
        for at in (8, 16, 20, 24, 28, 32, 39, 44, 48, 56, 88, off):
            bad = change(cd, at)
            with self.assertRaises(ValueError):
                codes.check_directory(code, bad, parts, {sha(bad)[:20]: 2})
