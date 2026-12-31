"""Exact pixel decisions from original photos and generated controls. No USB or attached-device access."""
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tools'), str(ROOT/'tests')]

import denali_frame_photo as frame
import test_denali_interval_photo as original
import test_denali_wire_photo as raw


def simulated(step, scale=1, **args):
    screen, _, words = original.capture(step, scale=scale, **args)

    def get(u, v):
        x, y = (u-31)//scale, (v-41)//scale
        if step in (136, 137) and 32 <= y < 64 and 576 <= x < 640:
            if x < 608:
                return original.WHITE
            if x % 16 < 12 and (x < 624 or step == 137):
                return original.GREEN
            return original.BLACK
        return screen(u, v)
    return (get, 62+2880*scale, 82+64*scale), words


class Screens(unittest.TestCase):
    def test_every_step_without_coordinates(self):
        for step in (46, 47, 48, *range(126, 136), 49, 136, 137):
            with self.subTest(step=step):
                source, words = simulated(step, 1+step % 2)
                result = frame.read(*source)
                self.assertEqual(result['glyphs']['label'], f'S{step:03d}')
                self.assertEqual(result['observation']['words'], [f'{w:08x}' for w in words])
                self.assertEqual(result['observation']['step'], step)
                self.assertNotIn('manual_entry_seen', result)

    def test_wrong_label_or_packet(self):
        for params in ({'status': 'S130'}, {'status': 'S048'}, {'status': 'S137'},
                       {'override': [0xd2bb0201, 0, 0xff312c31]}):
            with self.subTest(params=params), self.assertRaises(ValueError):
                frame.read(*simulated(49, **params)[0])

    def test_ambiguous_or_unknown_bitmap(self):
        font = frame.photo.font()
        table = {v: k for k, v in font.items()}
        a = sum((table[c] for c in 'S049'), ())
        b = sum((table[c] for c in 'S048'), ())
        bad = (*a[:7], *(0,)*21)
        for grids in ({}, {1: a, 2: b}, {1: a, 2: a, 3: b}, {1: bad}, {1: bad, 2: a}):
            with self.subTest(n=len(grids)), self.assertRaises(ValueError):
                frame.whole_label(grids, font)

    def test_progress_and_returns(self):
        (sample, width, height), _ = simulated(137)
        baseline = frame.read(sample, width, height)
        for group in ('lower_42_to_49', 'lower_126_to_135', 'extra_centers', 'return_tiles'):
            for j in range(len(baseline['lower'][group])):
                changed = baseline['lower'][group].copy()
                changed[j] = 'dark'
                with self.subTest(group=group, j=j), self.assertRaises(ValueError):
                    frame.crosscheck(baseline['observation'], baseline['glyphs'], baseline['lower'] | {group: changed})
        with patch.object(frame.wire, 'read', side_effect=AssertionError), self.assertRaises(ValueError):
            frame.read(lambda x, y: original.BLACK if 73 <= y < 105 and 159 <= x < 191 else sample(x, y), width, height)

    @unittest.skipUnless(all((m.DIR/k).is_file() for m in raw.PHOTOS.values() for k in m.PHOTOS) and
                         Path('/usr/bin/sips').is_file(), 'original photos and macOS image decoder')
    def test_field_originals(self):
        for key, src in raw.PHOTOS.items():
            with self.subTest(case=key):
                camera, = (p for p in src.PHOTOS if p != 'display.bmp')
                r = frame.source(src.DIR/camera)
                old = json.loads((ROOT/f'evidence/denali-{key}-live.json').read_bytes())['record']
                self.assertEqual(r['bitmap_sha256'], src.PHOTOS['display.bmp'])
                self.assertEqual(r['source_sha256'], src.PHOTOS[camera])
                self.assertEqual(r['observation']['words'], [f'{n:08x}' for n in old['words']])
                self.assertEqual(r['glyphs']['label'], f"S{old['step']:03d}")
                self.assertEqual(r['glyphs']['radii'], (0, 1, 2))
                self.assertEqual(r['lower']['return_tiles'], ['cyan']*8)
                self.assertEqual(r['lower']['extra_centers'], ['unlit']*2)

    @unittest.skipUnless(all(p.is_file() for p in raw.GUESTS.values()), 'guest banks')
    def test_overwritten_screen_is_not_promoted(self):
        result = frame.read(raw.Synthetic.pixels('graphics'), 2880, 64)
        self.assertEqual(result['glyphs']['label'], 'S137')
        with self.assertRaisesRegex(ValueError, 'lower reference'):
            frame.read(raw.Synthetic.pixels('text'), 2880, 64)


if __name__ == '__main__':
    unittest.main()
