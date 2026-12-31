"""Fault evidence is a typed terminal observation, never a substitute for a GIC ID packet."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tools'), str(ROOT/'tests')]

import denali_gic_id as marker
import denali_gic_id_bundle as release
import denali_gic_id_fault as fault
import denali_gic_id_tcg as tcg
from test_denali_gic_id_photo import pixels


def projected(get, scale, slope, skew):
    def camera(u, v):
        dx = (u-77)/scale
        y = ((v-155)/scale-dx*slope)/(1-skew*slope)
        x = dx-skew*y
        return get(round(x), round(y))
    return camera, round(2880*scale)+154, 460


class Terminal(unittest.TestCase):
    @unittest.skipUnless((release.CONTROL/'case-data0-0/frame.raw').is_file(), 'private simulation captures')
    def test_all_raw_captures(self):
        for case in tcg.CASES:
            for attempt in (0, 1):
                with self.subTest(case=case, attempt=attempt):
                    raw = (release.CONTROL/f'case-{case}-{attempt}/frame.raw').read_bytes()
                    args = (pixels(raw), 2880, 64)
                    if case not in tcg.FAULTS:
                        with self.assertRaises(ValueError):
                            fault.read(*args)
                        continue
                    n, bar = tcg.FAULTS[case]
                    item = fault.read(*args)['observation']
                    self.assertEqual(item['completed_green_tiles'], 2 if case == 'after' else n)
                    self.assertEqual(item['bar'], 'red' if bar == marker.RED else 'magenta')
                    self.assertIsNone(item['register_words'])

    def test_status_under_tilt(self):
        for n, color in ((0, marker.RED), (1, marker.MAGENTA), (2, marker.RED), (3, marker.MAGENTA)):
            get = pixels(marker.expected((0, 0, 0), fault=color, completed=n))
            for pose in ((1.25, -.035, .14), (1.18, .052, -.115), (1, 0, 0), (1.35, -.075, -.08)):
                with self.subTest(tiles=n, pose=pose):
                    status = fault.read(*projected(get, *pose))['observation']
                    self.assertEqual(status['completed_green_tiles'], n)
                    self.assertIsNone(status['register_words'])

    def test_nonterminal_or_inconsistent(self):
        get = pixels(marker.expected((0, 0, 0), fault=marker.RED, completed=1))
        for box, fill in (((0, 0, 64, 64), (0, 0, 0)), ((64, 32, 152, 60), (0, 255, 0)),
                          ((96, 0, 120, 28), (0, 255, 0)), ((128, 0, 152, 28), (255, 144, 0)),
                          ((107, 12, 110, 18), (0, 0, 0)), ((92, 36, 118, 51), (255, 0, 255))):
            def partial(u, v, box=box, fill=fill):
                return fill if box[0] <= u < box[2] and box[1] <= v < box[3] else get(u, v)
            with self.subTest(box=box), self.assertRaises(ValueError):
                fault.read(partial, 2880, 64)

        def repeated(x, y):
            return get(x, y % 85)
        with self.assertRaises(ValueError):
            fault.read(repeated, 2880, 155)


if __name__ == '__main__':
    unittest.main()
