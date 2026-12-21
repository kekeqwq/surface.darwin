"""Synthetic PPM controls; no emulator or host display needed."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import handoff_pixels as h


class HandoffPixels(unittest.TestCase):
    def test_exact_tile_and_negative_controls(self):
        prefix = b'P6\n80 64\n255\n'
        area = b''.join(bytes([255 if x < 64 and not ((x ^ y) & 8) else 0])*3
                        for y in range(64) for x in range(80))
        info = h.pixels(prefix+area)
        self.assertEqual(info['tile_sha256'], 'ce810a56212fd98b4f3b4fcb233bda78d4a9d37d2db0e3063b211fece39b8c28')
        self.assertEqual((info['width'], info['height']), (80, 64))
        for bad in (prefix+bytes(len(area)), prefix+b'\0'+area[1:], prefix+area[:-1], b'P6\n63 64\n255\n'+area):
            with self.assertRaises(ValueError):
                h.pixels(bad)
