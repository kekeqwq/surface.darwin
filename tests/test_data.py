"""The writable TCG target is isolated; verify the byte oracle, controller script and guard rails."""
import hashlib
import os
import struct
import sys
import unittest
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import c2
import data
import persist


class Data(unittest.TestCase):
    def test_packed_seed_and_disk_oracle(self):
        seed = persist.packed()
        self.assertEqual(struct.unpack('<8sII6Q', seed[:64]),
                         (b'DBRDISK1', 1, 4096, 262144, 2, 0, 8192, 63*4096, 4096))
        raw = seed[64:64+8192] + bytes(61*4096) + seed[-4096:]
        self.assertEqual(raw, data.logical())
        for invalid in (2, (1 << 28)+1):
            with self.assertRaises(ValueError):
                persist.packed(invalid)
        good, fault = data.overlay(), data.overlay(True)
        self.assertEqual(struct.unpack_from('<8sIIQ32sII', good), (b'SHNGDATA', 1, 64, 64,
                         hashlib.sha256(raw).digest(), 1, zlib.crc32(good[:60])))
        self.assertEqual(good, fault[:4*4096] + bytes(4096) + fault[5*4096:])
        self.assertEqual(fault[4*4096:5*4096], b'\xb7'*4096)
        expected = bytearray(raw)
        expected[7*512:9*512] = b'\xa5'*1024
        expected[-512:] = b'\xc3'*512
        for image in good, fault:
            view = bytearray(raw)
            bits = int.from_bytes(image[4096:8192], 'little')
            self.assertEqual(bits, (1 << 63) | 3)
            for i in range(64):
                if bits >> i & 1:
                    view[i*4096:(i+1)*4096] = image[(i+2)*4096:(i+3)*4096]
            self.assertEqual(view, expected)

    def test_backup_has_valid_crc_but_different_target(self):
        primary, backup = data.tables()
        other = data.tables(True)[1]
        self.assertEqual(primary[1024:], backup[:-512])
        self.assertNotEqual(backup[:-512], other[:-512])
        for copy in (backup, other):
            header = bytearray(copy[-512:-420])
            crc = struct.unpack_from('<I', header, 16)[0]
            header[16:20] = bytes(4)
            self.assertEqual(crc, zlib.crc32(header))
            self.assertEqual(struct.unpack_from('<I', header, 88)[0], zlib.crc32(copy[:-512]))

    def test_writes_and_barriers(self):
        for case in data.CASES:
            ops = data.transactions(case)
            changes = [None if not op else (start, count) for op, start, count in ops if op != 2]
            self.assertEqual(changes, {'create': [(32776, 8), None, (32768, 8), None, (32784, 8), (32792, 8),
                                                  (33288, 8), None, (32776, 8), None],
                                       'sync-error': [(32800, 8)]}.get(case, []))
            interval = '\n'.join(data.bus_lines(ops))
            data.check_bus(case, '', interval, '')
            for modified in (interval+'\npci_nvme_flush_ns nsid 0x1', interval.replace('sqid 1', 'sqid 2'),
                             interval.replace('lba 0x0', 'lba 0x1'), interval.rsplit('\n', 1)[0]):
                with self.assertRaises(ValueError):
                    data.check_bus(case, '', modified, '')
            with self.assertRaises(ValueError):
                data.check_bus(case, 'pci_nvme_write cid 99', interval, '')
            with self.assertRaises(ValueError):
                data.check_bus(case, '', interval, 'pci_nvme_read cid 99')

    def test_isolated_medium_and_profile(self):
        with self.assertRaises(ValueError):
            c2.DataMedium(Path('external'))
        with c2.DataMedium(bytes(64 << 20)) as medium:
            path = medium.checked_path()
            alias = path.with_suffix('.alias')
            os.link(path, alias)
            with self.assertRaises(ValueError):
                medium.checked_path()
            path.unlink()
            path.symlink_to(alias)
            with self.assertRaises(ValueError):
                medium.checked_path()
        self.assertFalse(alias.exists())
        for opts in [{'md': 'hfs'}, {'virt_ro': True}, {'root_bundle': b'policy'}]:
            with self.assertRaises(ValueError):
                c2.stage(None, None, True, store_case='create', **opts)
