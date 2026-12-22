import hashlib
import io
from pathlib import Path
import sys
import unittest
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import install_gpt as gpt
import install_nvme_rehearsal as nvme


class NvmeRehearsal(unittest.TestCase):
    def setUp(self):
        self.esp = gpt.Partition(1, gpt.ESP_TYPE, uuid.UUID(int=1).bytes_le, 10, 12, 'EFI')
        self.apfs = gpt.Partition(2, gpt.APFS_TYPE, uuid.UUID(int=2).bytes_le, 13, 80, 'Darwin')
        self.layout = gpt.Layout(100, uuid.UUID(int=3).bytes_le, 10, 80, (self.esp, self.apfs))

    def test_copy_stays_inside_the_esp_and_rejects_length_mismatch(self):
        base = b'A' * (10*512) + bytes(3*512) + b'B' * (87*512)
        src = b'X'*512 + bytes(512) + b'Y'*512
        dst = io.BytesIO(base)
        self.assertEqual(nvme.place_esp(dst, io.BytesIO(src), self.layout), hashlib.sha256(src).hexdigest())
        self.assertEqual(dst.getvalue(), base[:10*512]+src+base[13*512:])
        for bad in (src[:-512], src+bytes(512)):
            dst = io.BytesIO(base)
            with self.assertRaises(ValueError):
                nvme.place_esp(dst, io.BytesIO(bad), self.layout)
            self.assertEqual(dst.getvalue(), base)

    def test_read_scope_does_not_escape_to_apfs_or_gpt(self):
        ranges = []
        def read(lba, length):
            ranges.append((lba, length))
            return bytes(length)
        vol, n = nvme.partition_reader(read, self.esp)
        self.assertEqual(n, 3)
        self.assertEqual(vol(0, 3), bytes(1536))
        self.assertEqual(vol(2, 1), bytes(512))
        for bad in [(-1, 1), (3, 1), (2, 2), (0, 0), (0, 65)]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                vol(*bad)
        self.assertEqual(ranges, [(10, 1536), (12, 512)])
