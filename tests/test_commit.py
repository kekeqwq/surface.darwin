"""Verify that scratch APFS commits never authorize a generic writable disk."""
import struct
import sys
import unittest
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import apfs
import c2
import commit
import data


class Commit(unittest.TestCase):
    def test_scoped_profile(self):
        for claim in [(), ('create', 'digest'), ('create', bytes(31)), ('other', bytes(32))]:
            with self.assertRaises(ValueError):
                c2.stage(None, None, True, commit=claim)
        for other in ({'apfs_case': 'match'}, {'store_case': 'create'}, {'gop_phase': 1}, {'virt_ro': True}, {'md': 'blank'}):
            with self.assertRaises(ValueError):
                c2.stage(None, None, True, commit=('create', bytes(32)), **other)
        symbols = {apfs.START: 1, commit.BEGIN: 2}
        for bad in (None, object(), Path('external')):
            with self.assertRaises(ValueError):
                c2.trace(None, symbols, True, 'commit-create', 'cortex-a710', data_medium=bad)

    def test_overlay_geometry_and_claim(self):
        self.assertEqual(commit.END//512, 98320)
        primary, backup = commit.tables()
        self.assertEqual(primary[1024:], backup[:-512])
        self.assertNotEqual(primary, data.tables()[0])
        self.assertEqual(struct.unpack_from('<QQ', primary, 1024+6*128+32), (32768, 98319))
        header = commit.store_header(bytes(range(32)))
        self.assertEqual(len(header), 4096)
        self.assertEqual(struct.unpack_from('<8sIIQ32sII', header),
                         (b'SHNGDATA', 1, 64, 8192, bytes(range(32)), 1, zlib.crc32(header[:60])))
        self.assertEqual(header[64:], bytes(4096-64))
        with self.assertRaises(ValueError):
            commit.store_header(bytes(31))

    def test_fence_requires_full_compare(self):
        prefix = commit.prefix_ops()
        self.assertEqual(len(prefix), 292)
        self.assertEqual(prefix[-1], (2, 98304, 16))
        self.assertEqual(sum(s for op, b, s in prefix if b >= 32768 and b < 98320), 65552)
        def lines(ops):
            return '\n'.join(data.bus_lines(ops))
        self.assertEqual(commit.bus('bad-claim', '', lines(prefix), ''), [])
        for bad in [prefix[:-1], prefix+[(1, 32768, 8)], prefix+[(0, 0, 0)], prefix[:35]+prefix[36:]]:
            with self.assertRaises(ValueError):
                commit.bus('bad-claim', '', lines(bad), '')
        flush = (0, 0, 0)
        init = prefix+prefix[:2]+[(2, 32768, 8), (1, 32776, 8), flush, (1, 32768, 8), flush]+prefix[:2]
        ok = init+[(1, 32784, 16), (1, 32776, 8), flush]
        commit.bus('create', '', lines(ok), '')
        for bad in [ok[:-1], ok[:294]+ok[295:], init+[(1, 32768, 8), flush], init+[(1, 98320, 8), flush],
                    init+[(2, 98312, 16), flush], init+[(1, 32776, 16), flush], init+[(1, 32785, 8), flush]]:
            with self.assertRaises(ValueError):
                commit.bus('create', '', lines(bad), '')
        with self.assertRaises(ValueError):
            commit.bus('create', '', lines(ok).replace('cid 279 ', 'cid 280 '), '')
        with self.assertRaises(ValueError):
            commit.bus('create', '', lines(ok), 'pci_nvme_read')

    def test_file_operation_not_earlier_scan(self):
        def transfer(op, page):
            return '\n'.join(data.bus_lines([(op, 32768+8*(page+2), 8)]))
        commit.marker_transfer(transfer(1, 165), {165}, True)
        commit.marker_transfer(transfer(2, 165), {165}, False)
        for text in ['', transfer(2, 166), transfer(1, 165), transfer(2, 165)+'\n'+transfer(1, 168)]:
            with self.assertRaises(ValueError):
                commit.marker_transfer(text, {165}, False)
