"""Scratch filesystem boundaries, offline selection evidence and marker I/O controls."""
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import apfs
import c2
import data


class Scratch(unittest.TestCase):
    def test_volume_not_container(self):
        raw = bytearray(apfs.SIZE)
        def block(n, volume, identity):
            page = bytearray(4096)
            if volume:
                page[32:36] = b'APSB'
                page[240:256] = bytes([identity])*16
            else:
                struct.pack_into('<4sIQ', page, 32, b'NXSB', 4096, 8192)
                page[72:88] = bytes([identity])*16
            page[:8] = apfs.checksum(page)
            raw[n*4096:(n+1)*4096] = page
        block(0, False, 1)
        block(3, True, 2)
        block(8191, True, 2)
        self.assertEqual(apfs.superblocks(raw), {'volumes': 2, 'containers': 1,
                         'uuid': '02020202-0202-0202-0202-020202020202'})
        raw[-1] ^= 1
        with self.assertRaises(ValueError):
            apfs.superblocks(raw)
        block(8191, True, 3)
        with self.assertRaises(ValueError):
            apfs.superblocks(raw)
        block(8191, True, 2)
        block(0, False, 2)
        with self.assertRaises(ValueError):
            apfs.superblocks(raw)

    def test_sparse_seed_bounds(self):
        def encoded(offset):
            return struct.pack('<8sII6Q', b'DBRDISK1', 1, 4096, apfs.SIZE, 2, 0, 4096, offset, 4096)+b'F'*8192
        good = encoded(apfs.SIZE-4096)
        self.assertEqual(apfs.unpack(good), b'F'*4096+bytes(apfs.SIZE-8192)+b'F'*4096)
        for bad in [encoded(0), encoded(4096), encoded(8193), encoded(apfs.SIZE), good[:-1], good+b'x',
                    good[:-4096]+bytes(4096)]:
            with self.assertRaises(ValueError):
                apfs.unpack(bad)

    def test_uuid_refusal_and_volatile_contract(self):
        e = apfs.EVENT
        calls = [e]*3+[apfs.MOUNT, e, e, apfs.SEED]
        rows = [(1, 0, 0, 0), (2, 144, 144, 2), (3, 16 << 20, 32 << 20, 1), (4, 1, 1, 1), (10, 1, 1, 0)]
        negative = rows+[(5, 0, 0, 1)]
        self.assertFalse(apfs.validate('foreign', calls+[e], negative)['mounted_writable'])
        for bad in ([e, '_mount'], [data.ATTACH, e], [apfs.MODE, e], [e, '_native_ufs_store_read']):
            with self.assertRaises(ValueError):
                apfs.validate('foreign', calls+bad, negative)
        rows[1] = (2, 144, 144, 1)
        rows += [(5, 1, 1, 0), (6, 0, 0, 1), (7, 1, 1, 1), (8, 0, 1, 0), (9, 0, 0, 0)]
        calls += [data.ATTACH, apfs.MODE, e, '_mount', e, e, e, '_vnode_setasfirmlink', e]
        self.assertTrue(apfs.validate('match', calls, rows)['fsync_and_firmlink_readback'])
        for index in range(len(rows)):
            with self.assertRaises(ValueError):
                apfs.validate('match', calls, rows[:index]+rows[index+1:])
        with self.assertRaises(ValueError):
            apfs.validate('match', calls, rows[:-1]+[(9, 0, 5, 0)])

    def test_marker_uses_fsync_on_same_vnode(self):
        symbols = {'_vn_rdwr': 1, '_VNOP_FSYNC': 2}
        def row(pc, op, vp):
            return f' PC={pc:016x} X00={op:x} X01={vp:x}\nX02=1 X03=10\n'
        read = row(1, 0, 3)
        write = row(1, 1, 3)
        sync = row(2, 3, 0)
        apfs.marker_io(read+write+sync, read, symbols, True)
        apfs.marker_io(read, read, symbols, False)
        for wrong in (write+read+sync, read+write, read+sync+write, read+write+row(2, 4, 0), read+row(1, 1, 4)+sync):
            with self.assertRaises(ValueError):
                apfs.marker_io(wrong, read, symbols, True)

    def test_isolation(self):
        for extra in ({'virt_ro': True}, {'md': 'hfs'}, {'root_bundle': b'root'}, {'store_case': 'create'}, {'gop_phase': 3}):
            with self.assertRaises(ValueError):
                c2.stage(None, None, True, apfs_case='match', **extra)
        with self.assertRaises(ValueError):
            c2.stage(None, None, True, apfs_case='other')
        for opts in ({'nvme': True}, {'data_medium': object()}, {'screenshot': True}):
            with self.assertRaises(ValueError):
                c2.trace(None, {apfs.START: 1}, False, 'apfs-match', 'cortex-a710', **opts)
