import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import denali_prevm_tcg as t


class PreVmBatch(unittest.TestCase):
    def test_missing_or_partial_tiles(self):
        frame = bytearray(800*600*3)
        header = b'P6\n800 600\n255\n'
        for y in range(64, 96):
            for x in (64, 128, 192, 256, 320):
                i = 3*(800*y+x)
                frame[i:i+96] = b'\xff'*96
        self.assertEqual(t.entry.pixels(header+frame, prevm=True),
                         'abfad3de4b058c21d96e32c70993111b098adc5e3f19a0df4ef86d21383e9249')
        frame[3*(800*95+351)] = 0
        with self.assertRaises(ValueError):
            t.entry.pixels(header+frame, prevm=True)

    def test_sparse_checkpoints_are_not_execution_evidence(self):
        with self.assertRaises(ValueError):
            t.validate([t.ENTRY, t.entry.FIRST, t.KVA, t.ARM_INIT, t.PE, t.TILE, t.TOPOLOGY,
                        t.TILE, t.RTCLOCK, t.COUNTER, t.TILE, t.PROCESSOR, t.TILE, t.DONE-4])
