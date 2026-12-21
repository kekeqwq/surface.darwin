import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import denali_prevm_bounds as b


class PreVmBounds(unittest.TestCase):
    def test_offset_is_not_free(self):
        self.assertFalse(b.contains(b.BANK, b.SIZE, b.BANK+b.OFFSET, b.SIZE))
        self.assertFalse(b.contains(b.BANK, b.SIZE+b.OFFSET-1, b.BANK+b.OFFSET, b.SIZE))
        self.assertTrue(b.contains(b.BANK, b.SIZE+b.OFFSET, b.BANK+b.OFFSET, b.SIZE))
        self.assertFalse(b.contains(b.BANK, b.SIZE+b.OFFSET, b.BANK-1, 1))
        self.assertFalse(b.contains((1 << 64)-2, 3, (1 << 64)-1, 1))
        with self.assertRaises(ValueError):
            b.field_adt(bytes(11544))
        # A zero seed is the Denali failure mode: PE_get_random_seed returns 0
        # for an all-zero /chosen/random-seed and bootseed_init panics.
        with self.assertRaises(ValueError):
            b.field_adt(bytes(11544), bytes(256))
        with self.assertRaises(ValueError):
            b.field_adt(bytes(11544), bytes(255))

    def test_all_tiles(self):
        data = bytearray(800*600*3)
        hdr = b'P6\n800 600\n255\n'
        for y in range(64, 96):
            for x in (64, 128, 192, 256, 320, 384, 448, 512):
                i = (800*y+x)*3
                data[i:i+96] = b'\xff'*96
        self.assertEqual(b.entry.pixels(hdr+data, prevm=True, bounds=True),
                         'da8df351f16da6ebbb59a7d72c208287c61f5cd0401f1ba892451f94ae108084')
        data[3*(800*95+543)] = 0
        with self.assertRaises(ValueError):
            b.entry.pixels(hdr+data, prevm=True, bounds=True)
