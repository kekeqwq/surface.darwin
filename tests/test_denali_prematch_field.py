"""Independent photo and pre-match transfer checks. No disk enumeration, mounting or device writes."""
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))

import denali_prematch_receipt as receipt
import denali_prematch_usb as deploy
import denali_text_hint_live as live
from r0 import sha


class TextHintFrame(unittest.TestCase):
    def test_two_different_releases_at_one_stop(self):
        old = json.loads(live.earlier.OUTPUT.read_bytes())
        new = json.loads(live.OUTPUT.read_bytes())
        self.assertEqual(sha(live.OUTPUT), deploy.LIVE)
        self.assertEqual(new['inputs'], {k: sha(ROOT/k) for k in new['inputs']})
        self.assertEqual(new['prior_observation_sha256'], sha(live.earlier.OUTPUT))
        self.assertEqual(new['manual_entry_seen'], 'Denali XNU text hint - terminal test')
        self.assertEqual(new['menu_args_from_receipt'], 'window-auto=0')
        for k in ('manual_entry_seen', 'menu_args_from_receipt', 'usb_evidence_sha256', 'receipt_sha256',
                  'photos', 'fileset_sha256'):
            with self.subTest(changed=k):
                self.assertNotEqual(old[k], new[k])
        r = new['record']
        for k in ('words', 'crc16', 'step', 'label', 'lower_42_to_49', 'lower_126_to_135', 'return_tiles'):
            with self.subTest(same=k):
                self.assertEqual(old['record'][k], r[k])
        self.assertEqual(r['words'], [0xd2bb0201, 0, 0xff312c30])
        self.assertEqual(r['extra_centers'], ['unlit']*2)
        self.assertEqual(len(r['glyph_dark_max_light_min']), 5)
        self.assertTrue(new['machine_lockdown_returned'])
        self.assertFalse(any(new[k] for k in ('s049_restore_observed', 'field_page_tables_read', 'post_observed',
                                              'matching_observed', 'install_ready')))

    @unittest.skipUnless((live.DIR/'display.bmp').is_file(), 'private text hint photo')
    def test_exact_pixels_and_no_bit_repair(self):
        raw = (live.DIR/'display.bmp').read_bytes()
        self.assertEqual(live.decode(raw), json.loads(live.OUTPUT.read_bytes())['record'])
        get = live.frame.wire.bmp(raw)
        for idx in range(4):
            def broken(x, y, n=idx):
                return (182, 182, 182) if abs(x-round(81+30.7*n)) <= 4 and 975 <= y <= 984 else get(x, y)
            with self.subTest(index=idx), self.assertRaises(ValueError):
                live.read_label(broken)
        with self.assertRaises(ValueError):
            live.decode(raw[:256])

    def test_other_s049_cannot_authorize(self):
        with patch.object(live, 'OUTPUT', live.earlier.OUTPUT), patch.object(deploy.usb, 'find_target',
                side_effect=AssertionError('must never enumerate')) as lookup, self.assertRaises(ValueError):
            deploy.inputs()
        lookup.assert_not_called()


class Transfer(unittest.TestCase):
    def test_fresh_attachment_bound_for_lifetime_of_transfer(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(deploy, 'WORK', Path(folder)):
            a = {'session': 12, 'entry': 91, 'interface': 92, 'media_ids': [93, 94], 'media': ['fake', 'part']}
            with patch.object(deploy, 'current', return_value=a):
                guard = deploy.reserve('fake', 'part', {})
                guard()
                with self.assertRaises(ValueError):
                    deploy.reserve('fake', 'part', {})
            for key in a:
                with self.subTest(field=key), patch.object(deploy, 'current', return_value=a | {key: None}), \
                        self.assertRaises(ValueError):
                    guard()
            (Path(folder)/'attachment-12.json').write_text('{}')
            with patch.object(deploy, 'current', return_value=a), self.assertRaises(ValueError):
                guard()

    def test_release_selection(self):
        candidate = json.loads(deploy.CANDIDATE.read_bytes())
        self.assertEqual(sha(deploy.CANDIDATE), deploy.PIN)
        self.assertEqual(candidate['manifest']['prior_usb'], live.USB)
        self.assertEqual(candidate['manifest']['prior_receipt'], live.RECEIPT)
        self.assertEqual(candidate['manifest']['files'][deploy.bundle.PAYLOAD+deploy.bundle.STEM],
                         deploy.bundle.tcg.IMAGE)
        self.assertEqual(candidate['manual_entry'], 'Denali XNU pre-match - terminal test')
        self.assertEqual(candidate['stop'], 'S137')
        self.assertEqual(candidate['rehearsal']['prior'], 141)
        self.assertEqual(candidate['rehearsal']['after'], 146)
        self.assertEqual(candidate['rehearsal']['backup'], deploy.SWITCH.backup)
        self.assertFalse(candidate['surface_execution'])

    @unittest.skipUnless(receipt.OUTPUT.is_file(), 'no public deployment receipt')
    def test_public_transaction(self):
        report = json.loads(receipt.OUTPUT.read_bytes())
        self.assertEqual(report['candidate_sha256'], deploy.PIN)
        self.assertEqual(report['deployment_tool_sha256'], sha(Path(deploy.__file__)))
        self.assertEqual(report['prior_live_sha256'], deploy.LIVE)
        self.assertEqual(report['overlay_sha256'], json.loads(deploy.CANDIDATE.read_bytes())['manifest']['files'])
        self.assertEqual((report['preflight_files'], report['read_only_remount_files'],
                          report['prior_non_menu_files_preserved']), (141, 146, 140))
        self.assertEqual(report['rollback_sha256'], json.loads(live.receipt.OUTPUT.read_bytes())['overlay_sha256'][
            deploy.usb.ACTIVE])
        self.assertTrue(report['ejected'])
        self.assertFalse(any(report[key] for key in ('internal_media_modified', 'hardware_execution', 'install_ready')))


if __name__ == '__main__':
    unittest.main()
