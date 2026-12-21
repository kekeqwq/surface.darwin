"""Tiny restore metadata fragments. No real volume, installation, cryptographic key or archive extraction."""
import hashlib
import struct
import sys
import unittest
from collections import Counter
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import canonical_db as db
import os_canonical as meta
import os_catalog
import os_volume
import volume_files as files


def flip(data, index):
    return data[:index]+bytes([data[index] ^ 1])+data[index+1:]


def header(name, mode, size):
    body = ((b'TYP1F' if name else b'TYP1D')+b'PATP'+struct.pack('<H', len(name))+name+b'UID1\0GID1\0MOD2'+
            struct.pack('<H', mode)+b'FLG1\0CTMT'+bytes(12)+b'MTMT'+bytes(12))
    if name:
        body += b'DATB'+struct.pack('<I', size)
    return b'AA01'+struct.pack('<H', len(body)+6)+body


def page(index, previous, following, cells, leaf=False):
    raw = bytearray(db.PAGE)
    high = len(raw)
    for i, (key, value) in enumerate(cells):
        k = struct.pack('<QQ', *key) if key else b''
        content = struct.pack('<IIB', len(k), len(value) if leaf else value, 0)+k+(value if leaf else b'')
        high -= (len(content)+3) & -4
        struct.pack_into('<H', raw, 20+i*2, high)
        raw[high:high+len(content)] = content
    struct.pack_into('<4IHH', raw, 0, index, previous, following, 2 if leaf else 1, 20+2*len(cells), high)
    return bytes(raw)


def tree(*, second=4, minimum=(18, 0), previous=3, following=4, sentinel=db.SENTINEL):
    val = struct.pack('<HB32sx', 1, 32, b'v'*32)
    return [db.META.ljust(db.PAGE, b'\0'), page(1, 0, 0, [(None, 2)]), page(2, 0, 0, [(None, 3), (minimum, second)]),
            page(3, 0, following, [((0, 0), sentinel), ((15, 0), val)], True), page(4, previous, 0, [((18, 0), val)], True)]


def check_db(pages):
    with patch.object(db, 'PAGES', len(pages)):
        return list(db.records(memoryview(b''.join(pages))))


class Restore(unittest.TestCase):
    def test_only_a_complete_canonical_verification(self):
        with self.assertRaisesRegex(ValueError, 'existing verified'):
            os_volume.audit(None, True, canonical=True)

    def test_framing_and_exact_expansion(self):
        payload = b'bvx2payloadbvx$'
        frame = struct.pack('>QQ', 32, len(payload))+payload
        body = struct.pack('>4sQ', b'pbze', 32)+frame+frame
        def decode(packet):
            self.assertEqual(packet, payload)
            return b'1'*32
        with patch.object(meta, 'FRAME', 32), patch.object(meta, 'EXPANDED', 64):
            self.assertEqual(list(meta.frames(body, decode)), [b'1'*32]*2)
            for bad in (body[:-1], body+frame, body[:14], flip(body, 0), flip(body, 11), flip(body, 19), flip(body, 27),
                        flip(body, 28), flip(body, len(body)-1)):
                with self.assertRaises(ValueError):
                    list(meta.frames(bad, decode))
            for n in (0, 31, 33):
                with self.assertRaises(ValueError):
                    list(meta.frames(body, lambda _, size=n: bytes(size)))

    def test_archive_names_order_lengths_and_content(self):
        data = (('digest.db', b'abc', 0o600), ('mtree.txt', b'abcd', 0o644))
        entries = [(s, len(b), m, hashlib.sha256(b).hexdigest()) for s, b, m in data]
        first = header(b'', 0o700, 0)
        a, b = [header(s.encode(), m, len(v))+v for s, v, m in data]
        raw = first+a+b
        with patch.object(meta, 'ENTRIES', entries):
            self.assertEqual(meta.split_archive(raw), {'digest.db': b'abc', 'mtree.txt': b'abcd'})
            for bad in (first+b+a, a+b, first+a+a, raw[:-1], raw+b, raw.replace(b'digest.db', b'../raw.db'),
                        raw.replace(b'MTMT', b'MTMS'), flip(raw, 0), flip(raw, 4), flip(raw, len(raw)-1),
                        flip(raw, raw.index(b'DATB')+4)):
                with self.assertRaises(ValueError):
                    meta.split_archive(bad)

    def test_logical_lines_and_octal_names(self):
        self.assertEqual(list(meta.lines(b'# header\n\nA \\\n B\n')), [b'A  B'])
        for bad in (b'aa', b'a\r\n', b'\xff\n', b'x\0\n', b'a\\\n', b'a \\\n', b'a'*256+b' \\\n'+b'b'*256+b'\n'):
            with self.assertRaises(ValueError):
                list(meta.lines(bad))
        fields = b' inode=5 siblingid=0 nxattr=0'
        self.assertEqual(meta.entry(b'Some\\040file'+fields, 2)[0], 'Some file')
        for name in (b'.', b'..', b'\\056\\056', b'\\000', b'x/y', b'x\\057y', b'\\400', b'\\88', b'\\333'):
            with self.assertRaises(ValueError):
                meta.entry(name+fields, 2)
        for bad in (b'1x', b'-1', b'00', b'18446744073709551616', str(1 << 60).encode()):
            with self.assertRaises(ValueError):
                meta.number(bad)

    def test_mtree_matches_parents_forks_and_hardlinks(self):
        c = os_catalog.Catalog()
        c.dirs = {(1, 'root'): (2, 4), (1, 'private-dir'): (3, 4), (2, 'dir'): (4, 4), (4, 'link'): (5, 10),
                  (4, 'A'): (6, 8), (2, 'B'): (6, 8), (2, 'C'): (7, 8)}
        c.attrs = {5: {os_catalog.LINK: b''}, 7: {files.FORK: struct.pack('<IQ', 0, 17), files.DECMP: b''}}
        c.aliases = {60: (6, 4, 'A'), 61: (6, 2, 'B')}
        c.refs, c.runs = {6}, {6: [], 17: []}
        c.inodes[2] = bytes(92)
        text = (meta.DEFAULTS+b'\n. type=dir time=1111111111.000000000 btime=1111111111.000000000 '
                b'ctime=1111111111.000000000 ptime=1111111111.000000000 inode=2 siblingid=0 nxattr=0\n'
                b'dir type=dir inode=4 siblingid=0 nxattr=0\nlink type=link inode=5 siblingid=0 nxattr=0\n'
                b'A inode=6 siblingid=60 nxattr=0\n..\nB inode=6 siblingid=61 nxattr=0\n'
                b'C xattrsdigest=authapfs.17 inode=7 siblingid=0 nxattr=2\n..\n')
        owners, report = meta.bind(c, text)
        self.assertEqual(owners, {6: 6, 17: 7})
        self.assertEqual((report['names'], report['sibling_ids'], report['symlinks']), (6, 2, 1))
        self.assertEqual(report['root_timestamps_differ'], ['btime', 'mtime', 'ctime'])
        for old, new in ((b'.17 ', b'.16 '), (b'type=link', b'type=dir'), (b'A inode', b'B inode'), (b'..\nB', b'B'),
                         (b'id=61', b'id=60'), (b'id=61', b'id=0'), (b'inode=7', b'inode=6'), (b'attr=2', b'attr=1'),
                         (b'inode=6', b'inode=6 inode=6'), (b'ctime=', b'dtime='), (b'none.0', b'none.1')):
            with self.assertRaises(ValueError):
                meta.bind(c, text.replace(old, new))
        for bad in (text[:-3], text+b'..\n', text+text, text[:text.index(b'C xattr')]+b'..\n'):
            with self.assertRaises(ValueError):
                meta.bind(c, bad)

    def test_atime_only_on_root_dot_file(self):
        fields = b' inode=10 siblingid=0 nxattr=0'
        outer = b'.file atime=1111111111.000000000'+fields
        self.assertEqual(meta.entry(outer, 2)[0], '.file')
        self.assertEqual(meta.entry(b'.file'+fields, 7)[0], '.file')
        with self.assertRaises(ValueError):
            meta.entry(outer, 7)
        with self.assertRaises(ValueError):
            meta.entry(b'.file'+fields, 2)


class Digests(unittest.TestCase):
    def test_page_order_closure_and_neighbors(self):
        self.assertEqual(check_db(tree()), [(15, 0, 1, b'v'*32), (18, 0, 1, b'v'*32)])
        for bad in (tree(second=3), tree(second=5), tree(second=1), tree(previous=0), tree(following=0),
                    tree(minimum=(17, 0)), tree(sentinel=bytes(64)), tree()+[bytes(db.PAGE)]):
            with self.assertRaises(ValueError):
                check_db(bad)

    def test_toc_overlap_size_and_flags(self):
        pages = tree()
        cell, = struct.unpack_from('<H', pages[4], 20)
        for idx, pos in ((0, 0), (0, 4), (0, 8), (0, 24), (1, 12), (4, 0), (4, 16), (4, 18), (4, 20),
                         (4, cell), (4, cell+4), (4, cell+8), (4, cell+17), (4, cell+25), (4, cell+27), (4, cell+60)):
            with self.assertRaises(ValueError):
                check_db(pages[:idx]+[flip(pages[idx], pos)]+pages[idx+1:])
        raw = bytearray(pages[3])
        raw[22:24] = raw[20:22]
        with self.assertRaises(ValueError):
            db.node(raw, 3, True)

    def test_tail_record_widths_and_mutations(self):
        for n in (1, 4096, 4097, 8192, 8193, 12288, 12289, 16384):
            data = b's'*n
            base = (n+4095)//4096
            rows = [(41, 0, base, hashlib.sha256(data.ljust(base*4096, b'\0')).digest())]
            if base != 4:
                units = 1 if n <= 8192 else 2
                rows += [(41, 2, units, hashlib.sha256(data.ljust(units*8192, b'\0')).digest()),
                         (41, 4, 1, hashlib.sha256(data.ljust(16384, b'\0')).digest())]
            counts = Counter()
            db.compare([data], 41, n, iter(rows), counts)
            self.assertEqual(counts['logical_bytes'], n)
            self.assertEqual(counts['records_16k'], int(n <= 12288))
            for j, (s, at, count, h) in enumerate(rows):
                for wrong in ((s+1, at, count, h), (s, at+2, count, h), (s, at, count+1, h), (s, at, count, flip(h, 10))):
                    with self.assertRaises(ValueError):
                        db.compare([data], 41, n, iter(rows[:j]+[wrong]+rows[j+1:]), Counter())
            with self.assertRaises(ValueError):
                db.compare([data], 41, n, iter(rows[:-1]), Counter())

    def test_group_offsets_across_chunks(self):
        part = b'p'*65536
        sha = hashlib.sha256(part[:16384]).digest()
        rows = [(42, i, 4, sha) for i in range(0, 131072, 16384)]
        totals = Counter()
        db.compare([part, part], 42, 131072, iter(rows), totals)
        self.assertEqual(totals, {'records_4k': 8, 'logical_bytes': 131072})
        for wrong in ([part], [part, part, b'q'], [part[:100], part[100:], part], [part, flip(part, 65535)]):
            with self.assertRaises(ValueError):
                db.compare(wrong, 42, 131072, iter(rows), Counter())

    def test_exclude_only_verified_preallocated_zero_page(self):
        for runs in ([(4, 3)], [(4, 2), (10, 1)]):
            original = runs.copy()
            def check(kind, spare, layout=runs):
                return db.data_runs(lambda _: spare, layout, kind, 5000, 12288)
            self.assertEqual(check('lzvn', bytes(4096)), [(4, 2)])
            self.assertEqual(original, runs)
            for invalid in (b'', bytes(4095), b'X'*4096):
                with self.assertRaises(ValueError):
                    check('lzvn', invalid)
            with self.assertRaises(ValueError):
                check('plain', bytes(4096))
