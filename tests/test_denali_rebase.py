import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import denali_rebase_tcg as t


class Rebase(unittest.TestCase):
    def test_sparse_trace_is_not_a_capture(self):
        with self.assertRaises(ValueError):
            t.validate([t.ENTRY, t.entry.FIRST, t.KVA, t.ARM_INIT, t.REBASE, t.SET_HEADER, t.DONE-4])

    def test_twelve_bars(self):
        data = bytearray(800*600*3)
        for y in range(64, 128):
            for x in range(128, 496, 32):
                i = (800*y+x)*3
                data[i:i+48] = b'\xff'*48
        for y in range(64, 96):
            i = (800*y+64)*3
            data[i:i+96] = b'\xff'*96
        hdr = b'P6\n800 600\n255\n'
        self.assertEqual(t.entry.pixels(hdr+data, rebase=True),
                         '894d6138bb19ca6af8929c2551f9dc240486ad8aaeb3bb7b3af3a71e6cc03676')
        data[(800*127+495)*3] = 0
        with self.assertRaises(ValueError):
            t.entry.pixels(hdr+data, rebase=True)
