"""The detector sees neither the menu title nor any reference coordinate or expected packet."""
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))

import denali_counts_live as counts
import denali_hint_live as hint
import denali_interval_live as interval
import denali_prematch_wide_verify as wide
import denali_protection_live as protection
import denali_wire_photo as reader

PHOTOS = {'cache-counts': counts, 'lock-interval': interval, 'protection': protection, 'hint': hint}
GUESTS = {k: wide.WORK/v[0]/'banks.bin' for k, v in wide.PINS.items()}


class Bands(unittest.TestCase):
    @unittest.skipUnless(all((m.DIR/'display.bmp').is_file() for m in PHOTOS.values()), 'private field images')
    def test_four_photos(self):
        observed = []
        for name, source in PHOTOS.items():
            with self.subTest(frame=name):
                got = reader.inspect((source.DIR/'display.bmp').read_bytes())
                prior = json.loads((ROOT/f'evidence/denali-{name}-live.json').read_bytes())['record']
                self.assertEqual(got['bitmap_sha256'], source.PHOTOS['display.bmp'])
                self.assertEqual(got['observation']['words'], [f'{v:08x}' for v in prior['words']])
                self.assertEqual(got['observation']['phase'], prior['phase'])
                self.assertEqual(len(got['measured']['octets']), 12)
                self.assertNotIn('manual_entry_seen', got)
                observed.append(got['observation']['step'])
        self.assertEqual(observed, [48, 130, 130, 49])

    def test_invalid_bitmaps(self):
        for data in [b'', b'BM', b'BM'+bytes(52)]:
            with self.subTest(size=len(data)), self.assertRaises(ValueError):
                reader.inspect(data)


@unittest.skipUnless(all(p.is_file() for p in GUESTS.values()), 'private guest frames')
class Synthetic(unittest.TestCase):
    @staticmethod
    def pixels(mode):
        data = GUESTS[mode].read_bytes()

        def sample(x, y):
            off = (2880*y+x)*4
            return data[off:off+3][::-1]
        return sample

    def test_two_modes(self):
        for mode in GUESTS:
            get = self.pixels(mode)
            band = reader.locate(get, 2880, 64)
            self.assertEqual(reader.read(get, band)['words'], ['d2bb0201', '00000000', 'ff89bb94'])

    def test_ambiguous_or_missing_rejected_before_crc(self):
        get = self.pixels('graphics')
        for label, sample in [('duplicate', lambda x, y: get(x, y % 64)),
                              ('missing', lambda x, y: (0, 0, 0) if x > 2750 or y > 63 else get(x, y)),
                              ('byte gap', lambda x, y: (0, 0, 0) if 1100 <= x < 1160 or y > 63 else get(x, y))]:
            with self.subTest(label=label), patch.object(reader, 'packet', side_effect=AssertionError), self.assertRaises(ValueError):
                reader.locate(sample, 2880, 128)

    def test_change_each_data_cell_and_tag(self):
        get = self.pixels('text')
        band = reader.locate(get, 2880, 64)
        for x in (*wide.pixels.BITS, *(p[0] for p in band.tags)):
            def changed(u, v, center=x):
                if abs(u-center) <= 9 and 5 <= v < 27:
                    if center > 2780:
                        return 255, 20, 20
                    return (255, 176, 32) if get(u, v)[0] < 120 else (0, 224, 255)
                return get(u, v)
            with self.subTest(center=x), self.assertRaises(ValueError):
                reader.read(changed, band)


if __name__ == '__main__':
    unittest.main()
