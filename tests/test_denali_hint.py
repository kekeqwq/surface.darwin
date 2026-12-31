"""Regression checks for the two S130 photos, hint assertion and reversible menu switch. No media access."""
import json
import sys
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import denali_hint_menu as menu
import denali_hint_receipt as receipt
import denali_hint_tcg as guest
import denali_hint_usb as deploy
import denali_hint_verify as check
from denali_hint_menu import live, usb
from r0 import sha


class Frame(unittest.TestCase):
    def test_same_frame_data_distinct_release(self):
        old = json.loads((ROOT/'evidence/denali-lock-interval-live.json').read_bytes())
        path = ROOT/'evidence/denali-protection-live.json'
        new = json.loads(path.read_bytes())
        self.assertEqual(sha(path), menu.LIVE)
        self.assertNotEqual(old['photos']['source.jpg'], new['photos']['source.jpg'])
        self.assertNotEqual(old['fileset_sha256'], new['fileset_sha256'])
        self.assertNotEqual(old['manual_entry_seen'], new['manual_entry_seen'])
        self.assertEqual(new['record']['words'], old['record']['words'])
        self.assertEqual(new['record']['lower_126_to_135'], ['green']*5+['dark']*5)
        self.assertEqual(new['command_line_seen'], 'window-auto=0')
        self.assertEqual(new['record']['crc16'], 0x676e)
        self.assertFalse(new['prelink_return_confirmed'] or new['s130_return_confirmed'] or new['fault_pc_known'])
        self.assertEqual(list(new['static_only']['bl_kc_offsets']), ['s130', 'prelink', 's131', 'plkdata', 's132'])

    @unittest.skipUnless((live.DIR/'display.bmp').exists(), 'private photo')
    def test_photo_and_conflicting_patches(self):
        get = live.bmp((live.DIR/'display.bmp').read_bytes())
        self.assertEqual(live.decode(get)['label'], 'S130')
        for point, color in ((live.GEOMETRY.progress[5], (32, 224, 64)), (live.GEOMETRY.progress[4], (0, 0, 0)),
                             (live.GEOMETRY.tags[0], (220, 20, 20)), (live.GEOMETRY.octets[0][0], (255, 176, 32))):
            def changed(x, y, p=point, v=color):
                return v if max(abs(x-p[0]), abs(y-p[1])) <= 6 else get(x, y)

            with self.subTest(point=point), self.assertRaises(ValueError):
                live.decode(changed)


class Controls(unittest.TestCase):
    def test_experiment(self):
        self.assertEqual(guest.args('default')+' use_contiguous_hint=0',
                         guest.args('zero').replace(' use_contiguous_hint=0', '')+' use_contiguous_hint=0')
        self.assertEqual(guest.args('zero').replace('use_contiguous_hint=0', 'use_contiguous_hint=1'), guest.args('one'))
        with self.assertRaises(ValueError):
            guest.args('other')
        self.assertEqual(sha(check.EVIDENCE), deploy.CONTROL)
        rec = json.loads(check.EVIDENCE.read_bytes())
        self.assertEqual(rec['static']['field']['first_64k_group'], '0x19c000')
        for k, row in rec['guests'].items():
            success = k == 'zero'
            self.assertEqual(row['draws_from_s48'], [48, *range(126, 136), 49] if success else [48, *range(126, 131)])
            self.assertEqual(row['s049_stop'], success)
            self.assertEqual(row['panic'], not success)
            self.assertEqual(row['verified_pixels'], 16384)
            self.assertEqual(int(row['old_pte'], 16) ^ int(row['new_pte'], 16), 0 if success else 1 << 52)

    @unittest.skipUnless((check.ledger('default')/'cpu.log').exists(), 'private raw logs')
    def test_unexpected_hint_pa_or_frame(self):
        for case in check.CASES:
            d = check.ledger(case)
            cpu = (d/'cpu.log').read_text()
            syms = json.loads((d/'run.json').read_bytes())['symbols']
            rows, irq = check.records(cpu, syms)
            self.assertFalse(irq)
            i = next(i for i, r in enumerate(rows) if r.name == 'hint.compare')
            blocks = cpu.split(' PC=')
            pos = i+405
            self.assertIn('X24=fffffff0071a0000', blocks[pos])
            for wrong in ('X02=00000000481a1000', 'X08=00600000481a1603', 'X24=fffffff0071b0000'):
                start = blocks[pos].index(wrong[:4])
                value = blocks[pos][:start]+wrong+blocks[pos][start+len(wrong):]
                with self.subTest(case=case, wrong=wrong), self.assertRaises(ValueError):
                    check.page_checks(' PC='.join(blocks[:pos]+[value]+blocks[pos+1:]), rows, case == 'zero')
            raw = bytearray((d/'banks.bin').read_bytes())
            self.assertEqual(check.pixels(raw, case == 'zero'), 16384)
            raw[4*640+32*3200] ^= 1
            with self.assertRaises(ValueError):
                check.pixels(raw, case == 'zero')


class Menu(unittest.TestCase):
    @unittest.skipUnless((menu.release.WORK/'overlay'/usb.ACTIVE).exists(), 'private staging files')
    def test_menu_delta(self):
        old = tomllib.loads(menu.previous.menu())
        now = tomllib.loads(menu.menu())
        old['entry'][0]['title'] = menu.TITLE
        old['entry'][0]['args'] += ' use_contiguous_hint=0'
        self.assertEqual(old, now)
        self.assertEqual(now['boot'], {'timeout': -1, 'default': 'cpu-features'})
        self.assertEqual(menu.overlay_files(), {usb.ACTIVE: deploy.MENU_SHA})
        self.assertEqual(now['entry'][0]['args'], 'window-auto=0 use_contiguous_hint=0')

    def test_only_one_mutated_prior_file(self):
        before = {f'payload{i}': f'old{i}' for i in range(134)} | {usb.ACTIVE: 'prior'}
        files = {usb.ACTIVE: deploy.MENU_SHA}
        after = before | files | {menu.SWITCH.backup: 'prior'}
        receipt.inventory(before, files, after)
        for wrong in ({usb.ACTIVE: 'prior'}, {'payload133': 'changed'}, {menu.SWITCH.pending: 'pending'},
                      {menu.SWITCH.backup: 'wrong'}):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                receipt.inventory(before, files, after | wrong)
        with self.assertRaises(ValueError):
            receipt.inventory(before, files | {'payload0': 'old0'}, after)
