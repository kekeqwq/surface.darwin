"""Use RAM, temporary files and recorded TCG output only."""
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))

import denali_gic_id as marker
import denali_gic_id_bundle as release
import denali_gic_id_tcg as tcg
from r0 import sha


def opposite(row):
    return bytes(b ^ 255 for b in row)


class Format(unittest.TestCase):
    def test_known_values(self):
        for words, expected in ((tcg.VALUES['virt'], '0000003b00000050037a0008646f'),
                                ((0, 0, 0), '00000000000000000000000084f9')):
            row = marker.packet(words)
            self.assertEqual(row.hex(), expected)
            obs = marker.unpack(row, opposite(row))
            self.assertEqual(obs['words'], [f'{v:08x}' for v in words])
            self.assertEqual(obs['crc16'], expected[-4:])

    def test_all_version_bytes(self):
        for top in (0, 0xa501ab00):
            for n in range(256):
                with self.subTest(top=top, n=n):
                    values = (top | n, 0x800000d0, 0x16b001f)
                    data = marker.packet(values)
                    decoded = marker.unpack(data, opposite(data))
                    self.assertEqual(decoded['arch_rev'], n >> 4)
                    self.assertEqual(decoded['armcpu_version_condition'], 0x30 <= n < 0x40)
                    self.assertEqual(decoded['typer_low5'], 31)
                    self.assertEqual(decoded['ctlr_bit31'], 1)

    def test_no_bit_repair(self):
        base = marker.packet(tcg.RAM['mixed'])
        for j in range(112):
            row = bytearray(base)
            row[j//8] ^= 128 >> (j % 8)
            for a, b in ((row, opposite(base)), (base, opposite(row)), (row, opposite(row))):
                with self.subTest(bit=j), self.assertRaises(ValueError):
                    marker.unpack(a, b)
        for row in (base[:13], base+b'X'):
            with self.assertRaises(ValueError):
                marker.unpack(row, opposite(row))
        for words in ((0, 0), (0, 0, 0, 0), (-1, 0, 0), (0, 0, 1 << 32), (True, 0, 0)):
            with self.assertRaises(ValueError):
                marker.packet(words)

    def test_must_be_complete(self):
        words = tcg.VALUES['virt']
        good = marker.expected(words)
        self.assertEqual(marker.read_frame(good)['crc16'], '646f')
        for x, y in ((0, 0), (72, 8), (151, 59), (180, 12), (199, 59), (201, 5),
                     (2680, 50), (2000, 60), (220, 12), (224, 46), (2879, 63)):
            data = bytearray(good)
            data[y*11520+4*x+1] ^= 1
            with self.subTest(x=x, y=y), self.assertRaises(ValueError):
                marker.read_frame(data)
        for n in range(4):
            for fault in (marker.RED, marker.MAGENTA):
                with self.subTest(n=n, fault=fault), self.assertRaises(ValueError):
                    marker.read_frame(marker.expected(words, fault=fault, completed=n))
        with self.assertRaises(ValueError):
            marker.read_frame(good[:-1])


class Capture(unittest.TestCase):
    @unittest.skipUnless((release.CONTROL/'verified.json').is_file(), 'local TCG capture')
    def test_repeated_matrix(self):
        self.assertEqual(sha(release.CONTROL/'verified.json'), release.TCG)
        rep = tcg.review(release.CONTROL)
        self.assertEqual(rep, json.loads((release.CONTROL/'verified.json').read_bytes()))
        self.assertEqual(rep['guest_runs'], 30)
        cases = rep['cases']
        for key in tcg.VALUES:
            self.assertEqual(cases[key]['reads'], ['0xffe8', '0x0', '0x4'])
        self.assertEqual(cases['after']['green_tiles'], 2)
        self.assertEqual(cases['after-tiles']['green_tiles'], 3)
        self.assertEqual(cases['after']['reads'], cases['after-tiles']['reads'])
        for key, row in cases.items():
            with self.subTest(key=key):
                self.assertEqual(row['dist_writes'], 0)
                self.assertEqual(row['observation'] is not None, key in tcg.VALUES or key in tcg.RAM)
        field = (release.CONTROL/'field-0/marker.macho').read_bytes()
        virt = (release.CONTROL/'virt-0/marker.macho').read_bytes()
        with self.assertRaises(ValueError):
            marker.compare(virt, field)
        for case in tcg.CASES:
            with self.subTest(case=case), self.assertRaises(ValueError):
                tcg.code_for(field[512:], case)

    @unittest.skipUnless((release.live.deploy.WORK/'usb-readback.json').is_file(), 'private prior receipt')
    def test_release_is_separate(self):
        old = release.baseline()
        self.assertEqual(len(old), 146)
        self.assertEqual(set(old) & release.FILES, {release.usb.ACTIVE})
        self.assertNotIn(release.PAYLOAD+release.STEM+'.trustcache', release.FILES)
        self.assertIn('default = "cpu-features"', release.menu())
        self.assertNotIn('pre-match', release.menu())
        with patch.object(release, 'LIVE', '0'*64), self.assertRaises(ValueError):
            release.baseline()


if __name__ == '__main__':
    unittest.main()
