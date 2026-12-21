import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import denali_tables_tcg as t


class Tables(unittest.TestCase):
    def test_banks(self):
        va = 0xfffffff007004000
        self.assertEqual(t.geometry(0x880004000, va, 6 << 30), (3072, (6, 7), (0x880000000, 0xa00000000)))
        self.assertEqual(t.geometry(0x48004000, va, 864 << 20), (432, (1, 1), (0x48000000, 0x7e000000)))
        for pa, size in [(0x880000000, 6 << 30), (0x880004000, 6 << 30 | 4096),
                         (0x880004000, 8 << 30), (0x3fc0004000, 6 << 30)]:
            with self.assertRaises(ValueError):
                t.geometry(pa, va, size)

    def test_bound_pool(self):
        pages = (0xdd7000-0x4b95000)//4096
        word = 0x90000019 | ((pages & 3)<<29) | (((pages >> 2) & 0x7ffff)<<5)
        def fixture(w):
            return bytes(40)+w.to_bytes(4, 'little')
        self.assertEqual(t.check_pool(fixture(word)), 0xdd7000)
        for delta in (1, 32, 1 << 29, 1 << 31):
            with self.assertRaises(ValueError):
                t.check_pool(fixture(word ^ delta))

    def test_six_bars_only(self):
        data = bytearray(800*600*3)
        for y in range(64,128):
            for x in range(128,304,32):
                i = 3*(800*y+x)
                data[i:i+48] = b'\xff'*48
        frame = b'P6\n800 600\n255\n'+data
        self.assertEqual(t.entry.pixels(frame, tables=True), '2cdbe5d8898e3fd5ce09b0f9dfaad3f206b0b78d76c3248c5c3fb48005afdf0b')
        with self.assertRaises(ValueError):
            t.entry.pixels(frame)
        data[3*(800*127+303)] = 0
        with self.assertRaises(ValueError):
            t.entry.pixels(b'P6\n800 600\n255\n'+data, tables=True)
