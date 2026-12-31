"""Independent root status/color fixtures plus direct, untouched memory and prior camera frames."""
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tools'), str(ROOT/'tests')]

import denali_prematch_live as prior
import denali_root_loop_photo as reader
import denali_root_loop_wide_verify as wide
import test_denali_interval_photo as original

GUEST = wide.WORK/wide.PINS['graphics'][0]/'banks.bin'


def render(step, scale=1, *, cells=None, **kwargs):
    sample, _, _ = original.capture(step, scale=scale, **kwargs)
    if cells is None:
        cells = [original.GREEN, original.ORANGE if step == 139 else original.BLACK,
                 original.GREEN if step == 140 else original.BLACK]

    def get(u, v):
        x, y = (u-31)//scale, (v-41)//scale
        if 32 <= y < 64:
            if 16 <= x < 112:
                return cells[(x-16)//32] if (x-16) % 32 < 24 else original.BLACK
            if 576 <= x < 608:
                return original.WHITE
            if 608 <= x < 640:
                return original.GREEN if x % 16 < 12 else original.BLACK
        return sample(u, v)

    return get, 62+2880*scale, 82+64*scale


class Readout(unittest.TestCase):
    def test_three_outcomes(self):
        for step, crc in ((138, 'eec7'), (139, 'ddf6'), (140, '4461')):
            for scale in (1, 2):
                with self.subTest(step=step, scale=scale):
                    item = reader.read(*render(step, scale))
                    self.assertEqual(item['glyphs']['label'], f'S{step}')
                    self.assertEqual(item['observation']['crc16'], crc)
                    self.assertEqual(item['observation']['step'], step)
                    self.assertEqual(item['lower']['root_slots'], reader.SLOTS[step])

    def test_wrong_frame(self):
        g, o, b = original.GREEN, original.ORANGE, original.BLACK
        for changes in ({'cells': [g, o, g]}, {'cells': [g, b, b]}, {'cells': [g, o, b]}, {'cells': [b, b, g]},
                        {'cells': [g, (145, 177, 110), g]}, {'status': 'S139'}, {'phase': 11},
                        {'override': (0xd2bb0201, 0, 0xff8c4460)}, {'override': (0xd2bb0201, 0, 0xff8bddf6)}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                reader.read(*render(140, **changes))

    @unittest.skipUnless(GUEST.is_file(), 'private wide guest')
    def test_guest_without_geometry(self):
        data = GUEST.read_bytes()

        def read_pixel(x, y):
            if 0 <= x < 2880 and 0 <= y < 64:
                b, g, r = struct.unpack_from('BBB', data, 4*(x+2880*y))
                return r, g, b
            raise ValueError('outside capture')

        got = reader.read(read_pixel, 2880, 64)
        self.assertEqual(got['observation']['words'], ['d2bb0201', '00000000', 'ff8c4461'])
        self.assertEqual(got['lower']['root_slots'], ('green', 'black', 'green'))

    @unittest.skipUnless((prior.DIR/'display.bmp').is_file(), 'private pre-match image')
    def test_s137_is_not_a_result(self):
        with self.assertRaises(ValueError):
            reader.inspect((prior.DIR/'display.bmp').read_bytes())


if __name__ == '__main__':
    unittest.main()
