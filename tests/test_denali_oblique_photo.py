"""No external devices. Check complete D2 labels, adverse inputs and the pre-match photograph."""
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tools'), str(ROOT/'tests')]

import denali_oblique_photo as photo
import denali_prematch_live as live
import test_denali_frame_photo as screen
import test_denali_wire_photo as old
from r0 import sha

FRAMES = {**old.PHOTOS, 'text-hint': live.deploy.live, 'prematch': live}


class Labels(unittest.TestCase):
    def test_all_stages(self):
        for number in photo.frame.ORDER:
            with self.subTest(stage=number):
                source, words = screen.simulated(number, 2)
                result = photo.read(*source)
                self.assertEqual(result['glyphs']['label'], f'S{number:03d}')
                self.assertEqual(result['observation']['words'], [f'{w:08x}' for w in words])
                self.assertNotIn('manual_entry_seen', result)

    def test_no_packet_guided_search(self):
        get, w, h = screen.simulated(137, 2)[0]
        def damaged(x, y):
            return (113, 113, 113) if x < 275 else get(x, y)
        with patch.object(photo.frame.wire, 'read', side_effect=AssertionError) as read, self.assertRaises(ValueError):
            photo.read(damaged, w, h)
        read.assert_not_called()
        for label in ('S136', 'S049', 'S130'):
            with self.subTest(glyph=label), self.assertRaises(ValueError):
                photo.read(*screen.simulated(137, 2, status=label)[0])
        with self.assertRaises(ValueError):
            photo.read(*screen.simulated(137, 2, override=[0xd2bb0201, 0, 0xff89bb95])[0])

    def test_no_missing_stage_or_extra(self):
        for step, new in ((49, 136), (136, 137), (137, 136)):
            source, _ = screen.simulated(step, 2)
            sample, w, h = source
            other = screen.simulated(new, 2)[0][0]
            def replace(u, v, a=sample, b=other):
                return b(u, v) if 608 <= (u-31)//2 < 640 and 32 <= (v-41)//2 < 64 else a(u, v)
            with self.subTest(step=step, new=new), self.assertRaises(ValueError):
                photo.read(replace, w, h)

    def test_bad_size(self):
        for raw in (b'', b'BM', bytes(64)):
            with self.assertRaises(ValueError):
                photo.inspect(raw)

    @unittest.skipUnless(all((src.DIR/'display.bmp').is_file() for src in FRAMES.values()), 'private camera originals')
    def test_replay_six_originals(self):
        steps = []
        for name, src in FRAMES.items():
            with self.subTest(frame=name):
                raw = (src.DIR/'display.bmp').read_bytes()
                value = photo.inspect(raw)
                prior = json.loads((ROOT/f'evidence/denali-{name}-live.json').read_bytes())['record']
                self.assertEqual(value['bitmap_sha256'], src.PHOTOS['display.bmp'])
                self.assertEqual(value['observation']['words'], [f'{v:08x}' for v in prior['words']])
                self.assertEqual(value['glyphs']['label'], f"S{prior['step']:03d}")
                self.assertGreaterEqual(value['glyphs']['same_complete_grid'], 3)
                self.assertEqual(value['glyphs']['radii'], (0, 1, 2))
                steps.append(value['observation']['step'])
                if name == 'text-hint':
                    with self.assertRaises(ValueError):
                        live.decode(raw)
                if name == 'prematch':
                    self.assertEqual(live.decode(raw), prior)
        self.assertEqual(steps, [48, 130, 130, 49, 49, 137])

    def test_static_release(self):
        report = json.loads(live.OUTPUT.read_bytes())
        receipt = json.loads(live.receipt.OUTPUT.read_bytes())
        self.assertEqual(report['inputs'], {k: sha(ROOT/k) for k in report['inputs']})
        self.assertEqual(report['usb_evidence_sha256'], sha(live.receipt.OUTPUT))
        self.assertEqual(report['receipt_sha256'], receipt['receipt_sha256'])
        self.assertEqual(report['manual_entry_seen'], receipt['manual_entry'])
        self.assertEqual(report['photos'], live.PHOTOS)
        self.assertEqual(report['fileset_sha256'], live.bundle.tcg.IMAGE)
        self.assertEqual(report['static_boundaries']['terminal_stage'], 137)
        self.assertEqual(report['record']['words'], [0xd2bb0201, 0, 0xff89bb94])
        self.assertEqual(report['record']['extra_centers'], ['green', 'green'])
        self.assertTrue(all(report[k] for k in ('s049_observer_returned', 'post_wrappers_returned',
                            'zalloc_iokit_lockdown_returned', 'stop_before_StartIOKitMatching')))
        self.assertFalse(any(report[k] for k in ('post_test_execution_known', 's137_observer_return_observed',
                             'matching_observed', 'irq_delivery_proven', 'bsd_observed',
                             'userspace_observed', 'install_ready')))


if __name__ == '__main__':
    unittest.main()
