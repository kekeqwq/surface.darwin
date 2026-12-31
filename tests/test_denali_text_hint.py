"""Regression coverage for S049, the paired kernels and the temporary menu. No external media access."""
import copy
import json
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import denali_hint_live as live
import denali_hint_walk_verify as check
import denali_text_hint_bundle as bundle
import denali_text_hint_receipt as receipt
import denali_text_hint_usb as deploy
from denali_text_hint_bundle import tcg, usb
from r0 import sha


class Frame(unittest.TestCase):
    def test_advanced(self):
        a = json.loads((ROOT/'evidence/denali-protection-live.json').read_bytes())
        b = json.loads(live.OUTPUT.read_bytes())
        self.assertEqual(sha(live.OUTPUT), bundle.LIVE)
        self.assertEqual(a['fileset_sha256'], b['fileset_sha256'])
        self.assertEqual((a['record']['step'], b['record']['step']), (130, 49))
        self.assertEqual(b['record']['crc16'], 0x2c30)
        self.assertTrue(b['machine_lockdown_returned'])
        self.assertFalse(any(b[x] for x in ('s049_restore_observed', 'prior_s130_fault_pc_known', 'post_observed',
                                           'matching_observed', 'install_ready')))
        self.assertEqual(b['record']['lower_126_to_135'], ['green']*10)
        self.assertEqual(b['record']['lower_42_to_49'], ['white']*8)

    @unittest.skipUnless((live.DIR/'display.bmp').exists(), 'private frame')
    def test_consensus(self):
        p = live.bmp((live.DIR/'display.bmp').read_bytes())
        g = live.GEOMETRY
        self.assertEqual(live.decode(p), json.loads(live.OUTPUT.read_bytes())['record'])
        for point, color in [(xy, (0, 0, 0)) for xy in (*g.tags, *g.progress, *g.milestones, *g.returns)]+[
                (g.glyphs[0], (208, 208, 208)), (g.octets[0][0], (255, 176, 28)),
                (g.octets[8][0], (0, 255, 255)), (g.anchors[-1], (2, 255, 80))]:
            def changed(x, y, loc=point, val=color):
                return val if max(abs(x-loc[0]), abs(y-loc[1])) <= 6 else p(x, y)

            with self.subTest(point=point), self.assertRaises(ValueError):
                live.decode(changed)


class Mappings(unittest.TestCase):
    def test_walk(self):
        rec = json.loads(check.EVIDENCE.read_bytes())
        self.assertEqual(sha(check.EVIDENCE), tcg.WALK)
        self.assertEqual(len({x['va_pa_attributes_without_hint_sha256'] for x in rec['guests'].values()}), 1)
        for case, row in rec['guests'].items():
            self.assertEqual(row['distinct_l3'], 1724)
            self.assertEqual(row['changed_hint_bits'], 0)
            self.assertEqual(row['regions']['exec']['hint_groups'], 0 if case == 'global' else 31)
            self.assertEqual(sum(v['pages_4k'] for v in row['regions'].values()), 9400)
            self.assertTrue(row['s049_stop'])

    @unittest.skipUnless((check.ledger('local')/'walk.json').exists(), 'private guest tables')
    def test_reject_altered_mapping(self):
        data = json.loads((check.ledger('local')/'walk.json').read_bytes())
        self.assertEqual(check.verify_map(data, True)['regions']['exec']['hinted_pages'], 496)
        with self.assertRaises(ValueError):
            check.verify_map(data, False)
        for bit in (0, 7, 12, 52, 53, 54):
            raw = copy.deepcopy(data)
            i = next(i for i, (_, pte) in enumerate(raw['words']) if pte & check.HINT)
            raw['words'][i][1] ^= 1 << bit
            with self.subTest(bit=bit), self.assertRaises(ValueError):
                check.verify_map(raw, True)
        raw = copy.deepcopy(data)
        raw['words'][-1] = raw['words'][-2]
        with self.assertRaises(ValueError):
            check.verify_map(raw, True)

    @unittest.skipUnless((check.ledger('local')/'cpu.log').exists(), 'private CPU capture')
    def test_register_or_duplicate(self):
        d = check.ledger('local')
        cpu = (d/'cpu.log').read_text()
        rows, irq = tcg.prior.records(cpu, json.loads((d/'run.json').read_bytes())['symbols'])
        self.assertFalse(irq)
        index = next(i for i, r in enumerate(rows) if r.name == 'hint.compare')+404
        blocks = cpu.split(' PC=')
        self.assertEqual(check.comparisons(cpu, rows, 'local')['distinct_l3'], 1724)
        self.assertIn('X24=fffffff0071a0000', blocks[index+1])
        with self.assertRaises(ValueError):
            check.comparisons(cpu, rows, 'explicit')
        for key, value in (('X24', 'fffffff0071a1000'), ('X08', '00700000481a0683'), ('X01', '00600000481a0603')):
            part = blocks[index+1]
            start = part.index(key+'=')+4
            updated = part[:start]+value+part[start+16:]
            with self.subTest(key=key), self.assertRaises(ValueError):
                check.comparisons(' PC='.join(blocks[:index+1]+[updated]+blocks[index+2:]), rows, 'local')


class Media(unittest.TestCase):
    @unittest.skipUnless((deploy.WORK/'verified.json').exists(), 'private package')
    def test_menu(self):
        config = tomllib.loads(bundle.menu())
        self.assertEqual(config['boot'], {'default': 'cpu-features', 'timeout': -1})
        self.assertEqual(config['entry'][0]['args'], 'window-auto=0')
        self.assertEqual(config['entry'][0]['title'], bundle.TITLE)
        self.assertIn('Manual power off required.', config['entry'][0]['confirm'])
        self.assertFalse(config['kits']['autoload'])
        self.assertEqual(tcg.CHECKS, (*tcg.prior.CHECKS, tcg.INIT))
        self.assertEqual(len(tcg.CHECKS), 56)
        self.assertNotEqual(tcg.IMAGE, check.walk.IMAGE)

    def test_reservation(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(deploy, 'WORK', Path(tmp)), \
                mock.patch.object(deploy, 'current', return_value={'session': 11}) as cur:
            guard = deploy.reserve('whole', 'part', {})
            guard()
            with self.assertRaises(ValueError):
                deploy.reserve('whole', 'part', {})
            cur.return_value = {'session': 12}
            with self.assertRaises(ValueError):
                guard()

    @unittest.skipUnless(receipt.OUTPUT.exists(), 'receipt not yet published')
    def test_lineage(self):
        doc = json.loads(receipt.OUTPUT.read_bytes())
        self.assertEqual(doc['candidate_sha256'], deploy.PIN)
        self.assertEqual(doc['prior_live_sha256'], bundle.LIVE)
        self.assertEqual(doc['prior_usb_sha256'], live.USB)
        self.assertEqual(doc['read_only_remount_files'], 141)
        self.assertEqual(doc['prior_non_menu_files_preserved'], 135)
        self.assertEqual(doc['rollback'], bundle.SWITCH.backup)
        self.assertEqual(set(doc['overlay_sha256']), bundle.FILES)
        self.assertEqual(doc['overlay_sha256'][bundle.PAYLOAD+bundle.STEM], tcg.IMAGE)
        self.assertIn(usb.ACTIVE, doc['overlay_sha256'])
        self.assertTrue(doc['ejected'])
        self.assertFalse(doc['internal_media_modified'] or doc['hardware_execution'] or doc['install_ready'])


if __name__ == '__main__':
    unittest.main()
