"""Independent synthetic wrapped rings and negative APFS checkpoint controls."""
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import apfs_checkpoint as c

P = 4096
SIZE = 128
XID = 42


def obj(oid, kind, sub=0, xid=XID):
    data = bytearray(P)
    struct.pack_into('<QQII', data, 8, oid, xid, kind, sub)
    return data


def seal(buf):
    return c.checksum(buf)+bytes(buf[8:])


def sample():
    nx = obj(1, 0x80000001)
    struct.pack_into('<4sIQ', nx, 32, b'NXSB', P, SIZE)
    nx[72:88] = bytes(range(16))
    struct.pack_into('<IIQQ6IQQQIIQ', nx, 104, 4, 8, 4, 8, 1, 1, 3, 2, 6, 3, 101, 50, 102, 0, 1, 103)
    data = ((101, 0x80000005, 0, 14), (102, 0x80000011, 0, 15), (108, 0x80000002, 9, 8))
    maps = obj(7, 0x4000000c)
    struct.pack_into('<II', maps, 32, 1, len(data))
    result = {0: seal(nx), 4: seal(nx), 50: seal(obj(50, 0x4000000b, xid=41))}
    for i, (oid, kind, sub, addr) in enumerate(data):
        struct.pack_into('<IIIIQQQ', maps, 40+40*i, kind, sub, P, 0, 0, oid, addr)
        result[addr] = seal(obj(oid, kind, sub))
    result[7] = seal(maps)
    return result


def run(blocks):
    return c.inspect(lambda addr: blocks.get(addr, bytes(P)), SIZE)


def tweak(blocks, address, offset, fmt, value):
    raw = bytearray(blocks[address])
    struct.pack_into(fmt, raw, offset, value)
    blocks[address] = seal(raw)


class Checkpoint(unittest.TestCase):
    def test_wrapped_active_windows_and_bounded_read_order(self):
        pages = sample()
        reads = []

        def get(address):
            reads.append(address)
            return pages[address]

        result = c.inspect(get, SIZE)
        self.assertEqual(reads, [0, 4, 7, 14, 15, 8, 50])
        self.assertEqual(result, {'block_bytes': 4096, 'blocks': SIZE, 'descriptor_blocks': 2, 'mapped_blocks': 3,
                                  'volume_oid_count': 1, 'xid': XID, 'authorization_verified': False})

    def test_geometry_overflow_overlap_and_stale_current_nxsb(self):
        for addr, off, form, value in ((0, 40, '<Q', SIZE+1), (0, 104, '<I', 0x80000004),
                                      (0, 112, '<Q', 127), (0, 120, '<Q', 5),
                                      (0, 128, '<I', 3), (4, 16, '<Q', XID-1), (4, 184, '<Q', 104)):
            with self.subTest(address=addr, offset=off), self.assertRaises(ValueError):
                pages = sample()
                tweak(pages, addr, off, form, value)
                run(pages)

    def test_bad_map_address_aliases_and_incomplete_checkpoint(self):
        for offset, form, value in ((8, '<Q', 6), (32, '<I', 0), (36, '<I', 257), (36, '<I', 2),
                                    (48, '<I', 8192), (56, '<Q', 103), (72, '<Q', 50),
                                    (112, '<Q', 14), (104, '<Q', 101)):
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                pages = sample()
                tweak(pages, 7, offset, form, value)
                run(pages)

    def test_bound_objects_must_have_correct_xid_type_and_checksum(self):
        for addr, off, form, value in ((14, 24, '<I', 0x80000011), (15, 16, '<Q', XID-1), (8, 28, '<I', 0),
                                      (50, 16, '<Q', XID+1), (50, 8, '<Q', 51)):
            with self.subTest(address=addr, field=off), self.assertRaises(ValueError):
                pages = sample()
                tweak(pages, addr, off, form, value)
                run(pages)
        pages = sample()
        pages[8] = pages[8][:-1]+b'x'
        with self.assertRaisesRegex(ValueError, 'checksum'):
            run(pages)


if __name__ == '__main__':
    unittest.main()
