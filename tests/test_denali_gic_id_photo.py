"""Offline readout tests. The simulated camera does not supply registration points or a destination value."""
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))

import denali_gic_id as marker
import denali_gic_id_bundle as bundle
import denali_gic_id_photo as photo
import denali_gic_id_receipt as receipt
import denali_gic_id_tcg as tcg
from r0 import sha


def pixels(data):
    def get(x, y):
        if not (0 <= x < 2880 and 0 <= y < 64):
            return 24, 26, 29
        index = y*11520+x*4
        return data[index:index+3][::-1]
    return get


class Camera(unittest.TestCase):
    def test_affine(self):
        for scale, slope, shear in ((1.25, -.035, .14), (1.18, .052, -.115), (1, 0, 0)):
            get = pixels(marker.expected(tcg.RAM['mixed']))
            def camera(u, v, scale=scale, slope=slope, shear=shear, get=get):
                dx = (u-77)/scale
                y = ((v-156)/scale-dx*slope)/(1-slope*shear)
                x = dx-y*shear
                return get(round(x), round(y))
            with self.subTest(scale=scale):
                out = photo.read(camera, int(2880*scale)+154, 460)
                self.assertEqual(out['observation']['words'], ['a501473e', '800000d0', '016b001f'])
                self.assertEqual(out['consistent_geometry_radius_pairs'], 6)
                self.assertEqual(len(out['rows'][0]), 112)
                self.assertEqual(out['observation']['arch_rev'], 3)
                self.assertNotIn('manual_entry', out)

    def test_single_bad_cell_or_status(self):
        get = pixels(marker.expected(tcg.VALUES['virt']))
        for x, y in ((224, 14), (2652, 46), (188, 30), (2688, 30), (76, 14),
                     (108, 14), (140, 14), (76, 46), (108, 46), (140, 46)):
            def damaged(u, v, x=x, y=y):
                return (150, 151, 150) if abs(x-u) < 6 and abs(y-v) < 6 else get(u, v)
            with self.subTest(x=x, y=y), self.assertRaises(ValueError):
                photo.read(damaged, 2880, 64)

    def test_reject_partial_images(self):
        for n in range(4):
            for color in (marker.MAGENTA, marker.RED):
                get = pixels(marker.expected(None, fault=color, completed=n))
                with self.subTest(n=n, color=color), self.assertRaises(ValueError):
                    photo.read(get, 2880, 64)
        with self.assertRaises(ValueError):
            photo.inspect(b'BM')

    @unittest.skipUnless((bundle.CONTROL/'verified.json').is_file(), 'local captures')
    def test_guest_banks(self):
        for case in tcg.CASES:
            with self.subTest(case=case):
                raw = (bundle.CONTROL/f'case-{case}-0/frame.raw').read_bytes()
                get = pixels(raw)
                if case in tcg.RAM or case in tcg.VALUES:
                    self.assertEqual(photo.read(get, 2880, 64)['observation'], marker.read_frame(raw))
                else:
                    with self.assertRaises(ValueError):
                        photo.read(get, 2880, 64)


class Release(unittest.TestCase):
    def test_deploy_requires_present_observation(self):
        with patch.object(bundle, 'LIVE', '0'*64), patch.object(bundle.usb, 'find_target') as finder, \
                self.assertRaises(ValueError):
            receipt.deploy.deploy()
        finder.assert_not_called()

    def test_repeated_candidate(self):
        doc = json.loads(receipt.deploy.CANDIDATE.read_bytes())
        self.assertEqual(sha(receipt.deploy.CANDIDATE), receipt.PIN)
        self.assertEqual(doc['inputs'], {k: sha(ROOT/k) for k in doc['inputs']})
        self.assertEqual(doc['manifest']['files'][bundle.PAYLOAD+bundle.STEM], marker.FIELD)
        self.assertNotEqual(doc['manifest']['files'][bundle.PAYLOAD+bundle.STEM], marker.VIRT)
        self.assertEqual(doc['manifest']['gic_writes'], 0)
        self.assertEqual(doc['manifest']['rehearsal']['after'], 150)

    @unittest.skipUnless(receipt.OUTPUT.is_file(), 'no public field receipt')
    def test_transaction(self):
        doc = json.loads(receipt.OUTPUT.read_bytes())
        self.assertEqual(doc['candidate_sha256'], receipt.PIN)
        self.assertEqual(doc['prior_live_sha256'], bundle.LIVE)
        self.assertEqual(doc['deployment_tool_sha256'], sha(Path(receipt.deploy.__file__)))
        self.assertEqual(doc['expected_gicd_reads'], ['0x1700ffe8', '0x17000000', '0x17000004'])
        self.assertEqual([doc[k] for k in ('preflight_files', 'read_only_remount_files',
                         'prior_non_menu_files_preserved')], [146, 150, 145])
        self.assertTrue(doc['ejected'])
        self.assertFalse(any(doc[k] for k in ('internal_media_modified', 'xnu_transfer', 'gic_write_requested',
                                              'hardware_execution', 'install_ready')))


if __name__ == '__main__':
    unittest.main()
