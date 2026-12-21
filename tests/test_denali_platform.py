import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import denali_platform_tcg as t


class Platform(unittest.TestCase):
    def test_sparse_and_wrong_order_rejected(self):
        pcs = [t.ENTRY, t.entry.FIRST, t.KVA, t.ARM_INIT, t.STATIC_IF, t.ARGS_COPIED,
               t.PE, t.DT_INIT, t.DT_LOOKUP, t.PE_RETURN, t.DONE-4]
        with self.assertRaises(ValueError):
            t.validate(pcs)
        pcs[5], pcs[6] = pcs[6], pcs[5]
        with self.assertRaises(ValueError):
            t.validate(pcs)

    def test_fourteen_bars(self):
        data = bytearray(800*600*3)
        for y in range(64, 128):
            for x in range(128, 560, 32):
                i = (800*y+x)*3
                data[i:i+48] = b'\xff'*48
        for y in range(64, 96):
            i = (800*y+64)*3
            data[i:i+96] = b'\xff'*96
        header = b'P6\n800 600\n255\n'
        self.assertEqual(t.entry.pixels(header+data, platform=True),
                         '0eea96e4cb66c943932857a1a542aee2a1026bdb430879541740ce4a2c1dd525')
        data[(800*127+559)*3] = 0
        with self.assertRaises(ValueError):
            t.entry.pixels(header+data, platform=True)
