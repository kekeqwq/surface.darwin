from dataclasses import replace
import hashlib
from io import BytesIO
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import install_gpt as gpt
from install_nvme_group_rehearsal import copy_store, extent


class NvmeGroupRehearsal(unittest.TestCase):
    def setUp(self):
        self.layout = gpt.Layout(256, bytes(16), 16, 223, (
            gpt.Partition(1, gpt.ESP_TYPE, bytes(16), 16, 63, 'EFI'),
            gpt.Partition(2, gpt.APFS_TYPE, bytes(16), 64, 223, 'Darwin')))
        self.source = bytearray(8192)
        self.source[32:36] = b'NXSB'
        struct.pack_into('<IQ', self.source, 36, 4096, 2)

    def test_copy_confined_to_apfs_extent(self):
        start, _ = extent(self.layout, len(self.source))
        image = (b'0' * start) + bytes(len(self.source)) + (b'1' * (256*512-start-len(self.source)))
        dst = BytesIO(image)
        source = BytesIO(self.source)
        self.assertEqual(copy_store(dst, source.read, self.layout, len(self.source)),
                         hashlib.sha256(self.source).hexdigest())
        self.assertEqual(dst.getvalue(), image[:start] + self.source + image[start+len(self.source):])

    def test_refuses_bad_type_overlap_and_short_or_changed_store(self):
        e, a = self.layout.partitions
        for invalid in (replace(a, first=e.last), replace(a, type_guid=gpt.ESP_TYPE),
                        replace(a, last=self.layout.last_usable+1), replace(a, last=a.first+15)):
            with self.assertRaises(ValueError):
                extent(replace(self.layout, partitions=(e, invalid)), len(self.source))
        wrong = bytes(self.source[:36]) + struct.pack('<IQ', 4096, 3) + bytes(self.source[48:])
        for bad in (self.source[:-1], wrong, bytes(len(self.source))):
            dst = BytesIO(bytes(256*512))
            with self.assertRaises(ValueError):
                copy_store(dst, BytesIO(bad).read, self.layout, len(self.source))
            self.assertEqual(dst.getvalue(), bytes(256*512))
