import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import denali_c_entry_tcg as c


class DenaliCEntry(unittest.TestCase):
    def test_reject_unobserved_trace(self):
        with self.assertRaises(ValueError):
            c.validate([c.ENTRY, c.FIRST, c.VIRTUAL, c.ARM_INIT, c.DONE-4])

    def test_c_marker_distinct_from_mmu(self):
        frame = bytearray(800*600*3)
        header = b'P6\n800 600\n255\n'
        for y in range(64, 128):
            for x in range(128, 432, 32):
                i = (y*800+x)*3
                frame[i:i+48] = b'\xff'*48
        for y in range(64, 96):
            i = (y*800+64)*3
            frame[i:i+96] = b'\xff'*96
        self.assertEqual(c.entry.pixels(header+frame, c_entry=True),
                         '6afc7c84db3b437e952a8d3b6314e51644a668ae3723f5fa0ca1b1595c07e14c')
        frame[(127*800+431)*3] = 0
        with self.assertRaises(ValueError):
            c.entry.pixels(header+frame, c_entry=True)

    def test_reject_missing_headers(self):
        for blob in (b'', bytes(0x19a000)):
            with self.assertRaises(ValueError):
                c.headers(blob)
