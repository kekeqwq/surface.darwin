import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import denali_mmu_tcg as m


class DenaliMmu(unittest.TestCase):
    def test_ranges(self):
        self.assertEqual(m.mappings(0x880004000, 6 << 30, 0xe4800000, 11520, 0xe878000),
                         (0x880200000, 0x888a00000, 0x8be800000, 0xe48b4000, 180))
        self.assertEqual(m.mappings(0x48004000, 864 << 20, 0x7c7a0000, 3200, 0xa878000),
                         (0x48200000, 0x50a00000, 0x7e800000, 0x7c7d2000, 50))
        args = [0x880004000, 6 << 30, 0xe4800000, 11520, 0xe878000]
        for i, value in enumerate([0x880000000, 7 << 30, 0xe4801000, 11524, 0x8804000]):
            bad = args.copy()
            bad[i] = value
            with self.assertRaises(ValueError):
                m.mappings(*bad)

    def test_both_stages(self):
        frame = bytearray(800*600*3)
        for y in range(64,128):
            for x in range(128,368,32):
                i = (y*800+x)*3
                frame[i:i+48] = bytes([255])*48
        header = b'P6\n800 600\n255\n'
        with self.assertRaises(ValueError):
            m.entry.pixels(header+frame, mmu=True)
        for y in range(64,96):
            i = (y*800+64)*3
            frame[i:i+96] = bytes([255])*96
        self.assertEqual(m.entry.pixels(header+frame, mmu=True),
                         '55804a991c62101a44e3a96f4b08ddf455c008c9e817ab3e2f197c114d0063d7')
        frame[(127*800+367)*3] = 0
        with self.assertRaises(ValueError):
            m.entry.pixels(header+frame, mmu=True)
