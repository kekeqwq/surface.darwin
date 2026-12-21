"""Synthetic files only: no component download, Apple binaries, keys, devices or mounted volumes."""
import hashlib
import io
import os
import struct
import sys
import tempfile
import unittest
import zlib
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import apfs
import cryptex
import restore_member as archive
import volume_auth as auth
import volume_files as files
import volume_seal as seal
import volumes

PAGE = 4096


def h(data):
    return hashlib.sha256(data).digest()


def change(data, at):
    return data[:at]+bytes([data[at] ^ 1])+data[at+1:]


def checksum(page):
    return apfs.checksum(page)+bytes(page[8:])


def nxsb():
    raw = bytearray(PAGE)
    struct.pack_into('<QQII4sIQ', raw, 8, 1, 8, 0x80000001, 0, b'NXSB', PAGE, 12)
    raw[72:88] = b'c'*16
    struct.pack_into('<IIQQIIII', raw, 104, 3, 1, 3, 2, 1, 0, 2, 2)
    struct.pack_into('<Q', raw, 160, 6)
    struct.pack_into('<IQ', raw, 180, 1, 1000)
    return raw


class Restore(unittest.TestCase):
    def test_archive_exact_length_crc_and_independent_pin(self):
        raw = b'AEA1'+bytes(range(100))
        crc, pin = zlib.crc32(raw), hashlib.sha384(raw).hexdigest()
        with patch.object(archive, 'CHUNK', 9):
            self.assertEqual(archive.stream(io.BytesIO(raw), len(raw), crc, pin), h(raw).hex())
            for bad in (raw[:-1], raw+b'!', change(raw, 88), b'X'+raw[1:]):
                with self.assertRaises(ValueError):
                    archive.stream(io.BytesIO(bad), len(raw), crc, pin)
            for n, expect, digest in [(3, crc, pin), (len(raw), crc ^ 1, pin), (len(raw), crc, h(raw).hex())]:
                with self.assertRaises(ValueError):
                    archive.stream(io.BytesIO(raw), n, expect, digest)
        with patch.object(archive.shutil, 'disk_usage', return_value=SimpleNamespace(free=archive.RESERVE+1)):
            archive.room(Path('.'), 0)
            for n in (-1, 1, 2):
                with self.assertRaises(ValueError):
                    archive.room(Path('.'), n)

    def test_no_alias_replacement_or_mutation(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp).resolve()
            path, alt = folder/'test', folder/'other'
            path.write_bytes(b'1234')
            path.chmod(0o400)
            with archive.checked_file(path, 4) as f:
                self.assertEqual(f.read(), b'1234')
            for action in ('link', 'symlink', 'mode', 'replace', 'touch', 'size'):
                with self.subTest(action=action), self.assertRaises(ValueError):
                    if action == 'link':
                        os.link(path, alt)
                    elif action == 'symlink':
                        alt.symlink_to(path)
                    elif action == 'mode':
                        path.chmod(0o600)
                    with archive.checked_file(alt if action == 'symlink' else path, 5 if action == 'size' else 4):
                        if action == 'replace':
                            alt.write_bytes(b'1234')
                            alt.chmod(0o400)
                            os.replace(alt, path)
                        elif action == 'touch':
                            os.utime(path, (4, 4))
                alt.unlink(missing_ok=True)
                path.chmod(0o400)

    def test_raw_pages_tail_and_header(self):
        data = checksum(nxsb())+bytes(11*PAGE)
        expected = h(data[:PAGE])+h(bytes(PAGE))*11
        header = bytearray(544)
        header[:8] = b'VROOT01\0'
        struct.pack_into('<QQ', header, 24, len(data), 12)
        header[40:120] = b'v'*16+h(data)+h(expected)
        header[152] = 1
        original = hashlib.sha384(data).hexdigest()
        def check(raw=data, signed=header, manifest=original):
            return cryptex.page_table(io.BytesIO(raw), len(data), signed, h(data).hex(), b'v'*16, manifest)
        with patch.object(archive, 'CHUNK', 5*PAGE):
            self.assertEqual(check(), (expected, 11))
            for bad in (change(data, 9), data[:-1], data+b'X', change(data, len(data)-1)):
                with self.assertRaises(ValueError):
                    check(bad)
            for i in (0, 24, 32, 40, 56, 88, 152):
                with self.assertRaises(ValueError):
                    check(signed=change(header, i))
            with self.assertRaises(ValueError):
                check(manifest='0'*96)

    def test_fixed_raw_export_never_uses_existing_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp).resolve()
            target, source = folder/'SystemOS.raw.dmg', folder/'opaque'
            stage = folder/'cryptex-check'/target.name
            stage.parent.mkdir()
            source.write_bytes(b'AEA1')
            def fake(*args):
                if args[0] == 'info':
                    self.assertEqual(args, ('info', '--plist', '--stdinpassphrase', source))
                    return {'Image Format': 'RAW', 'Size Info': {'Total Bytes': PAGE, 'Sector Count': 8}}
                self.assertEqual(args, ('create', 'from', '--format', 'RAW', '--plist', '--stdinpassphrase', source, stage))
                stage.write_bytes(bytes(PAGE))
                return {'image-path': str(stage)}
            with patch.object(cryptex, 'RAW', target), patch.object(cryptex, 'SOURCE', source), \
                    patch.object(os, 'geteuid', return_value=501), patch.object(archive, 'room'), \
                    patch.object(cryptex, 'diskutil', side_effect=fake) as call:
                self.assertEqual(cryptex.export_raw(stage, PAGE), stage)
                for p in (target, source, stage):
                    with self.assertRaises(ValueError):
                        cryptex.export_raw(p, PAGE)
                self.assertEqual(call.call_count, 2)
                self.assertEqual(source.read_bytes(), b'AEA1')
                self.assertFalse(target.exists())

    def test_no_replace_or_implicit_publication(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp).resolve()
            stage = folder/'stage'
            stage.mkdir()
            data = {'SystemOS.manifest': b'original'}
            with patch.object(volumes, 'ARTIFACTS', folder):
                with self.assertRaises(ValueError):
                    cryptex.policies(stage, data, False)
                cryptex.policies(stage, data, True)
                cryptex.policies(stage, data, False)
                for bad in ('App.vroot', 'SystemOS.manifest', '../out'):
                    with self.assertRaises(ValueError):
                        cryptex.policies(stage, {bad: b'modified'}, True)
                self.assertEqual((folder/'SystemOS.manifest').read_bytes(), b'original')

    def test_explicit_refresh(self):
        for module, args in ((cryptex, []), (archive, ['SystemOS'])):
            with patch.object(sys, 'argv', ['tool', *args, '--record']), patch.object(module, 'check') as action:
                with self.assertRaises(ValueError):
                    module.main()
                action.assert_not_called()

    def test_im4p_no_trailing_manifest(self):
        prefix = b'\x30\x81\xe2\x16\x04IM4P\x16\x04cssy\x16\x010\x04\x81\xd0'
        body = struct.pack('<4I', 2, 0, 1, 32)+h(b'root')+bytes(160)
        data = prefix+body
        self.assertEqual(auth.payload(data, b'cssy'), body)
        for raw in (data[:-1], data+b'!', change(data, 2), change(data, 10), change(data, 28),
                    data[:-1]+b'!', prefix+body[:16]+bytes(192)):
            with self.assertRaises(ValueError):
                auth.payload(raw, b'cssy')
        with self.assertRaises(ValueError):
            auth.payload(data, b'casy')
        with self.assertRaises(ValueError):
            auth.checked('SystemOS', data)

    def test_zip_identities_are_unique(self):
        members = {key: (name, size, compressed) for key, name, size, compressed, *_ in volumes.PIN.values()}
        info = [SimpleNamespace(filename=name, compress_type=kind) for _, name, _, _, kind, _ in volumes.PIN.values()]
        pins = {key: {'Digest': bytes.fromhex(digest)} for key, _, _, _, _, digest in volumes.PIN.values()}
        src = SimpleNamespace(stream=SimpleNamespace(size=volumes.TOTAL_IPSW), cache=volumes.collection.CACHE,
                              zip=SimpleNamespace(infolist=lambda: info), info=members.get, identity={'Manifest': pins})
        volumes.check_members(src)
        info.append(info[-1])
        with self.assertRaises(ValueError):
            volumes.check_members(src)
        info.pop()
        pins['OS']['Digest'] = bytes(48)
        with self.assertRaises(ValueError):
            volumes.check_members(src)


class Trees(unittest.TestCase):
    def test_current_ring_wrap_and_older_copy(self):
        header = nxsb()
        active = checksum(header)
        struct.pack_into('<Q', header, 984, 3)
        checkpoint = bytearray(PAGE)
        struct.pack_into('<QQIII', checkpoint, 8, 5, 8, seal.PHYSICAL | 12, 0, 1)
        older = bytearray(active)
        older[16] = 7
        pages = {0: checksum(header), 3: active, 4: checksum(older), 5: checksum(checkpoint)}
        self.assertEqual(seal.current(pages.__getitem__, 12), (8, 6, 1000))
        for i, other in ((4, active), (4, checksum(change(active, 16))), (0, checksum(change(header, 104))),
                         (5, checksum(change(checkpoint, 16))), (3, checksum(change(active, 184))), (0, change(header, 8))):
            with self.assertRaises(ValueError):
                seal.current({**pages, i: other}.__getitem__, 12)

    def test_object_checksum_xid_and_integrity(self):
        page = bytearray(PAGE)
        struct.pack_into('<QQII4IQ', page, 8, 100, 8, 30, 0, 2, 0, 1, 128, 0)
        page[128:160] = h(b'catalog')
        good = checksum(page)
        self.assertEqual(seal.object_header(good, 100, 9, 30), 8)
        seal.integrity(good, h(b'catalog'))
        for oid, xid, kind in ((101, 9, 30), (100, 7, 30), (100, 8, 13)):
            with self.assertRaises(ValueError):
                seal.object_header(good, oid, xid, kind)
        for i in (32, 36, 40, 44, 48, 158):
            with self.assertRaises(ValueError):
                seal.integrity(checksum(change(page, i)), h(b'catalog'))
        with self.assertRaises(ValueError):
            seal.object_header(change(good, 4095), 100, 8, 30)

    def test_fixed_tree_mapping_bounds_and_cycle(self):
        header, leaf = bytearray(PAGE), bytearray(PAGE)
        struct.pack_into('<QQIIIII', header, 8, 7, 4, seal.PHYSICAL | 11, 0, 0, 0, seal.PHYSICAL | 2)
        header[48] = 8
        struct.pack_into('<QQIIHHIHH', leaf, 8, 8, 4, seal.PHYSICAL | 2, 11, 7, 0, 1, 0, 4)
        struct.pack_into('<HHQQ', leaf, 56, 0, 16, 100, 4)
        struct.pack_into('<IIQ', leaf, PAGE-56, 8, PAGE, 11)
        struct.pack_into('<6IQQ', leaf, PAGE-40, 18, PAGE, 16, 16, 16, 16, 1, 1)
        def check(raw):
            return seal.omap({7: checksum(header), 8: checksum(raw)}.__getitem__, 7, 4, 12)
        self.assertEqual(check(leaf), {100: (4, 8, 11)})
        for i in (68, PAGE-56, PAGE-52, PAGE-8):
            with self.assertRaises(ValueError):
                check(change(leaf, i))
        with self.assertRaises(ValueError):
            seal.omap({7: checksum(header), 8: checksum(leaf)}.__getitem__, 7, 4, 11)
        struct.pack_into('<HH', leaf, 32, 5, 1)
        struct.pack_into('<Q', leaf, PAGE-56, 8)
        with self.assertRaisesRegex(ValueError, 'cycle'):
            check(leaf)

    def test_parent_hash_and_child_minimum(self):
        root, leaf = bytearray(PAGE), bytearray(PAGE)
        key = struct.pack('<Q', (3 << 60) | 2)
        for page, flags, level, size in ((root, 25, 1, 40), (leaf, 26, 0, 100)):
            struct.pack_into('<HHIHH', page, 32, flags, level, 1, 0, 8)
            struct.pack_into('<4H', page, 56, 0, 8, size, size)
            page[64:72] = key
        struct.pack_into('<Q32s6IQQ', root, PAGE-80, 2, h(leaf), 450, PAGE, 0, 0, 8, 100, 1, 2)
        mapping = {20: (2, 8, 4), 22: (2, 8, 6)}
        def check(parent, child):
            return seal.catalog({4: parent, 6: child}.__getitem__, mapping, 20, h(parent))
        self.assertEqual(check(root, leaf)[2]['metadata_tree_nodes'], 2)
        for at in (32, 34, 56, 64, PAGE-80, PAGE-41, PAGE-8):
            with self.assertRaises(ValueError):
                check(change(root, at), leaf)
        with self.assertRaisesRegex(ValueError, 'hash mismatch'):
            check(root, change(leaf, 100))
        struct.pack_into('<H', leaf, 60, PAGE-64)
        with self.assertRaisesRegex(ValueError, 'overlapping'):
            seal.entries(leaf, False, False, 0)


class Streams(unittest.TestCase):
    def test_fragmented_fork_and_logical_padding(self):
        raw = bytes(range(200))*25
        packed = struct.pack('<II', 8, 9+len(raw))+b'\xff'+raw
        blocks = {1: packed[:PAGE], 3: packed[PAGE:].ljust(PAGE, b'\0')}
        rows = {(7, 0): struct.pack('<QQ', PAGE, 1), (7, PAGE): struct.pack('<QQ', PAGE, 3)}
        runs, lengths = files.extent_index(rows, 4)
        self.assertEqual(lengths, {7: 2*PAGE})
        def parts():
            return files.chunks(blocks.__getitem__, runs[7], len(packed), len(raw), self.fail)
        record = b'\x02'+h(raw.ljust(2*PAGE, b'\0'))
        self.assertEqual(files.compare(parts(), record, len(raw)), raw[:32])
        for bad in (record[:-1], record*2, change(record, 0), b'\x02'+h(packed.ljust(2*PAGE, b'\0')), b'\x02'+h(raw)):
            with self.assertRaises(ValueError):
                files.compare(parts(), bad, len(raw))
        for part, at in ((1, 0), (1, 4), (3, 0), (3, PAGE-1)):
            blocks[part] = change(blocks[part], at)
            with self.assertRaises(ValueError):
                files.compare(parts(), record, len(raw))
            blocks[part] = change(blocks[part], at)
        for key, data in [((7, 2*PAGE), rows[7, PAGE]), ((7, PAGE), struct.pack('<QQ', PAGE, 4)),
                          ((7, PAGE), struct.pack('<QQ', PAGE-1, 2)), ((7, PAGE), struct.pack('<QQ', PAGE, 0))]:
            with self.assertRaises(ValueError):
                files.extent_index({(7, 0): rows[7, 0], key: data}, 4)

    def test_mixed_runs_and_incomplete_decompression(self):
        data = struct.pack('<3I', 12, 16, 18)+b'test\xff!'
        page = data.ljust(PAGE, b'\0')
        def read(decoder):
            return list(files.chunks(lambda _: page, [(1, 1)], len(data), 65537, decoder))
        self.assertEqual(read(lambda _d, n: bytes(n)), [bytes(65536), b'!'])
        with self.assertRaises(ValueError):
            read(lambda _d, n: bytes(n+1))
        for runs in ([], [(1, 2)]):
            with self.assertRaises(ValueError):
                list(files.chunks(lambda _: page, runs, len(data), len(data), None))

    def test_hash_record_continuity_and_final_length(self):
        records = {}
        def push(offset, count):
            key = struct.pack('<QQ', 1, (1 << 56) | offset)
            files.file_hash(records, 1, key, struct.pack('<HB32s', count, 32, h(bytes(count*PAGE))))
        push(0, 4)
        for at, count in ((0, 1), (1, 1), (32768, 1), (16384, 0), (16384, 5)):
            with self.assertRaises(ValueError):
                push(at, count)
        push(16384, 1)
        self.assertEqual(files.compare([bytes(16385)], records[1], 16385), bytes(32))
        with self.assertRaises(ValueError):
            push(32768, 1)
        with self.assertRaises(ValueError):
            files.compare([], records[1], 16385)

    def test_inline_and_fork_identity(self):
        inode = bytearray(108)
        struct.pack_into('<Q', inode, 8, 10)
        struct.pack_into('<QHHBBH', inode, 84, 3, 1, 8, 4, 0, 4)
        inline = struct.pack('<HH4sIQ', 2, 20, b'fpmc', 9, 3)+b'\xcc123'
        self.assertEqual(files.file_info(inode, {files.DECMP: inline}), ('inline', None, 3, 0, 3))
        resource = struct.pack('<HH3Q24x', 1, 48, 11, 9, PAGE)
        compressed = struct.pack('<HH4sIQ', 2, 16, b'fpmc', 14, 3)
        self.assertEqual(files.file_info(inode, {files.DECMP: compressed, files.FORK: resource}), ('lzbitmap', 11, 9, PAGE, 3))
        for attrs in ({}, {files.DECMP: compressed}, {files.DECMP: inline, files.FORK: resource}, {files.DECMP: change(inline, 20)}):
            with self.assertRaises(ValueError):
                files.file_info(inode, attrs)
