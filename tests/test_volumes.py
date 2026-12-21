"""No IPSW or source cache needed: synthetic geometry and mutated App trace controls."""
import hashlib
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import apfs
import app
import c2
import volumes


class Volumes(unittest.TestCase):
    def test_external_table_offsets(self):
        def header(blocks):
            raw = bytearray(544)
            raw[:8] = b'VROOT01\0'
            struct.pack_into('<QQ', raw, 24, blocks*4096, blocks)
            raw[56:120] = b'a'*32+b'b'*32
            return raw
        headers = {name: header(n) for name, n in zip(('OS', 'SystemOS', 'App'), (3538432, 712192, 13312))}
        rows, end = volumes.layout(headers)
        self.assertEqual([row['bytes'] for row in rows], [14493417472, 2917138432, 54525952, 113229824, 22790144, 425984])
        self.assertEqual(end, 17603493888)
        page = volumes.manifest(rows, end)
        self.assertEqual(struct.unpack_from('<8sIIQ', page), (b'SHNGROOT', 2, 6, end))
        for i, row in enumerate(rows):
            off = 24+128*i
            self.assertEqual(row['offset'] % volumes.MIB, 0)
            self.assertEqual(page[off+56:off+88], (b'a' if i < 3 else b'b')*32)
            self.assertEqual(page[off+88:off+128], bytes(40))
            self.assertEqual(struct.unpack_from('<II', page, off+48), (512, 1) if i < 3 else (4096, 3))
        cases = volumes.parser_inputs(page)
        self.assertEqual(len(set(cases)), 8)
        for i, sample in enumerate(cases, 1):
            self.assertEqual(hashlib.sha256(sample[:4064]).digest() == sample[4064:], i != 3)
        for bad in ({'App': headers['App']}, dict(reversed(headers.items())), dict(headers, OS=header(127)),
                    dict(headers, OS=header(0)), dict(headers, SystemOS=bytes(544))):
            with self.assertRaises(ValueError):
                volumes.layout(bad)

    def test_geometry_history_is_not_capacity(self):
        def record(xid, count=13312, start=11881):
            blk = bytearray(4096)
            struct.pack_into('<Q', blk, 16, xid)
            struct.pack_into('<IQ', blk, 36, 4096, count)
            struct.pack_into('<IIQ', blk, 104, 8, 124, start)
            return blk
        ring = {11882+2*i: record(15+i) for i in range(4)}
        ring[0] = record(18)
        ring[4] = record(10, 30606, 1)
        volumes.checkpoints(ring, 13312)
        for i, wrong in ((0, record(18, 30606)), (11882, record(15, 30606)), (0, record(18, start=13311)),
                         (11888, record(19)), (4, record(18, 30606)), (11883, record(18))):
            with self.assertRaises(ValueError):
                volumes.checkpoints({**ring, i: wrong}, 13312)
        with self.assertRaises(ValueError):
            volumes.checkpoints(ring, 30606)
        # Keep the stricter geometry for unrelated scratch Data volumes.
        with self.assertRaises(ValueError):
            apfs.superblocks(bytes(52 << 20))

    def test_app_isolation(self):
        for opts in ({'md': 'hfs'}, {'apfs_case': 'match'}, {'root_bundle': b'policy'}, {'commit': ('create', bytes(32))},
                     {'virt_ro': True}, {'store_case': 'reopen'}, {'gop_phase': 3}):
            with self.assertRaises(ValueError):
                c2.stage(None, None, True, app_case='cached', **opts)
        with self.assertRaises(ValueError):
            c2.stage(None, None, True, app_case='unknown')
        for opts in ({'nvme': True}, {'data_medium': object()}, {'screenshot': True}):
            with self.assertRaises(ValueError):
                c2.trace(None, {app.START: 1}, True, 'app-cached', 'cortex-a710', **opts)

    def test_window_and_cache_trace(self):
        start, table = 256, 13568
        whole = [(table, 32), (table+32, 32), (table+64, 32), (table+96, 8)]
        prefix = [(0, 1)]+whole
        app.transfers('bad-table', prefix, [], [], [])
        for ops in (prefix[:-1], prefix+[(start, 1)], prefix+whole):
            with self.assertRaises(ValueError):
                app.transfers('bad-table', ops, [], [], [])
        requests = [(7, 2), (1024, 1)]
        counts = [(13, 3, 3, 0), (14, 1, 2, 0), (15, 2, 1536, 0)]
        cached = prefix+[(start, 2), (table, 1), (start+128, 1), (table+1, 1)]+whole
        hashes = [(0, 4096)]*3
        app.transfers('cached', cached, requests, hashes, counts)
        for ops in (cached[:-1], cached[:5]+cached[6:], cached+[(table, 1)], cached[:-4]+whole[::-1],
                    cached[:5]+[(start-1, 2)]+cached[6:]):
            with self.assertRaises(ValueError):
                app.transfers('cached', ops, requests, hashes, counts)
        for bad in (hashes[:2], [(1, 4096)]+hashes[1:], hashes[:2]+[(0, 512)]):
            with self.assertRaises(ValueError):
                app.transfers('cached', cached, requests, bad, counts)
        counts[1] = (14, 0, 0, 0)
        wired = prefix+[(start, 2), (start+128, 1)]
        indexes = [(0, 4096), (1, 4096), (128, 4096)]
        app.transfers('wired', wired, requests, indexes, counts)
        for ops in (wired+whole, wired+[(table, 1)], cached):
            with self.assertRaises(ValueError):
                app.transfers('wired', ops, requests, indexes, counts)
