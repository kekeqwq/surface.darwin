from pathlib import Path
import sys
import tomllib
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import denali_timer_syndrome_tcg as syn
import denali_timer_snapshot as field
import marker_live


def cyan(esr, flags, entry=0x001fd055):
    return ['C'+f'{entry:032b}'[::-1], f'{esr:032b}'[::-1], f'{flags:032b}'[::-1]]


class SyndromeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = field.usb.load('evidence/denali-timer-syndrome-tcg.json')
        cls.controls = cls.record['controls']

    def test_each_instruction_and_incomplete_adds(self):
        self.assertEqual(list(syn.CASES), self.record['diskless_cases'])
        self.assertEqual(list(syn.REPEATS), self.record['repeated_cases'])
        self.assertEqual(self.record['field_marker_sha256'], field.SYNDROME.marker_sha)
        counts = (0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 3, 3, 3, 4, 4, 4, 5, 5, 5)
        for i, count in enumerate(counts):
            with self.subTest(offset=4*i):
                item = syn.decode(self.controls[f'udf-{4*i:02x}'])
                self.assertEqual(item['completed'], count)
                self.assertEqual(item['fault'], {'elr_offset': 4*i, 'marker_text_offset': 0x3e4+4*i,
                                                 'esr_low32': 0x02000000, 'EC': 0, 'IL': 1, 'ISS': 0})
                self.assertIsNone(item['PPI27_priority'])
                self.assertEqual(item['ICC'], {'SRE_low3': 7 if count else None, 'PMR': 208 if count >= 2 else None,
                                               'RPR': None, 'IGRPEN1': 1 if count >= 4 else None,
                                               'CTLR_low2': 0 if count >= 5 else None, 'HPPIR1': None})

    def test_same_site_different_syndromes(self):
        for name, esr, ec, iss in [('udf-40', 0x02000000, 0, 0), ('brk-40', 0xf2005a37, 0x3c, 0x5a37),
                                   ('align-40', 0x96000021, 0x25, 0x21)]:
            with self.subTest(name=name):
                obs = syn.decode(self.controls[name])
                self.assertEqual(obs['completed'], 5)
                self.assertEqual(obs['fault'], {'elr_offset': 64, 'marker_text_offset': 0x424,
                                                'esr_low32': esr, 'EC': ec, 'IL': 1, 'ISS': iss})
                self.assertIsNone(obs['ICC']['HPPIR1'])
        # Independent synthetic input. Raw ISS is not interpreted without the EC.
        r = syn.decode(cyan(0xffffffff, 0xbf73f840))
        self.assertEqual((r['fault']['EC'], r['fault']['IL'], r['fault']['ISS']), (63, 1, 0x1ffffff))
        self.assertEqual((r['PFR0_GIC'], r['ICC']['PMR'], r['ICC']['CTLR_low2']), (3, 248, 3))
        self.assertEqual((r['GICD_RWP'], r['GICR_RWP'], r['PPI27_group_bit']), (1, 1, 1))
        self.assertEqual(syn.decode(cyan(0, 0x00010000))['fault']['esr_low32'], 0)

    def test_invalid_site_progress_and_layout(self):
        # An ICC cyan row cannot be reused as a syndrome: its low byte is not a site for count 5.
        old = field.usb.load('evidence/denali-timer-icc-live.json')
        with self.assertRaises(ValueError):
            syn.decode([r['decoded'] for r in old['samples']['rows']])
        for invalid in [0xa1f1d03c, 0xa1f1d041, 0xa1f1d04c, 0xc1f1d040, 0xa1f0d040, 0xa1e1d040,
                        0x01110000, 0x01710004, 0x01010100, 0x21f10010, 0x29710010]:
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                syn.decode(cyan(0x02000000, invalid))
        for fields in ([], ['C', '0', '0'], cyan(0, 0x01010000, 0x50), cyan(0, 0x01010000, 0x1010),
                       ['C'+'0'*40, '0'*40, '0'*40]):
            with self.assertRaises(ValueError):
                syn.decode(fields)
        with self.assertRaises(ValueError):
            syn.injected(bytes(3584), 'udf-40')
        with self.assertRaises(ValueError):
            syn.check_field_delta(bytes(4096), bytes(4096))

    def test_normal_and_guarded_frames_unchanged(self):
        prior = field.usb.load('evidence/denali-timer-icc-tcg.json')
        for name, frame in prior['controls'].items():
            if name == 'partial':
                self.assertNotEqual(frame, self.controls[name])
                self.assertEqual(syn.decode(self.controls[name])['fault']['esr_low32'], 0x96000021)
                continue
            self.assertEqual(frame, self.controls[name])
            if frame:
                self.assertEqual(syn.decode(frame), dict(syn.icc.decode(frame), fault=None))
        self.assertEqual([r['name'] for r in self.record['efi_runs']], list(syn.source.RUNS))
        for r, previous in zip(self.record['efi_runs'], prior['efi_runs'], strict=True):
            retry = r['name'] in syn.pair.RETRY_RUNS
            self.assertEqual(r['sha256']['p0.efi'], syn.STALE if retry else syn.APP)
            self.assertNotEqual(r['sha256']['p0.efi'], previous['sha256']['p0.efi'])
            if r['name'] == 'wrong-frequency':
                self.assertNotIn('rows', r)
                continue
            self.assertEqual(r['attempt'], 2 if retry else 1)
            self.assertEqual(r['sha256']['frame.raw'], previous['sha256']['frame.raw'])
            self.assertEqual(syn.decode(r['rows']), r['observation'])

    def test_surface_pc_is_hppir1_not_pack_or_count(self):
        ev = field.usb.load('evidence/denali-timer-syndrome-live.json')
        usb = field.usb.load(ev['deployment'])
        self.assertEqual(ev['receipt_sha256'], usb['receipt_sha256'])
        self.assertEqual(ev['marker_sha256'], field.SYNDROME.marker_sha)
        lines = [r['decoded'] for r in ev['samples']['rows']]
        self.assertEqual(lines, cyan(0x02000000, 0xa173f840))
        obs = syn.decode(lines)
        self.assertEqual(obs, ev['observation'])
        self.assertEqual(obs['completed'], 5)
        self.assertEqual(obs['fault'], {'elr_offset': 0x40, 'marker_text_offset': 0x424,
                                        'esr_low32': 0x02000000, 'EC': 0, 'IL': 1, 'ISS': 0})
        self.assertEqual(obs['ICC'], {'SRE_low3': 7, 'PMR': 248, 'RPR': None, 'IGRPEN1': 0,
                                      'CTLR_low2': 0, 'HPPIR1': None})
        site = ev['site']
        self.assertEqual(int(site['macho_file_offset'], 16), 512 + obs['fault']['marker_text_offset'])
        word = int.from_bytes(bytes.fromhex(site['instruction_le']), 'little')
        self.assertEqual(word, 0xd538cc42)
        self.assertEqual([word >> k & m for k, m in ((19, 3), (16, 7), (12, 15), (8, 15), (5, 7), (0, 31))],
                         [3, 0, 12, 12, 2, 2])

    def test_requires_the_icc_fault_and_its_receipt(self):
        live = field.usb.load('evidence/denali-timer-icc-live.json')
        self.assertEqual(field.SYNDROME.receipt_sha, live['receipt_sha256'])
        with patch.object(syn, 'verify_capture') as verify:
            field.verify_capture(Path('.'), field.SYNDROME)
            for key in ('observed', 'driver_sha256', 'photo_sha256', 'marker_sha256', 'result', 'receipt_sha256',
                        'observation', 'gtdt'):
                with self.subTest(key=key), patch.object(field.usb, 'load', return_value=live | {key: ''}), \
                        self.assertRaises(ValueError):
                    field.verify_capture(Path('.'), field.SYNDROME)
            for key in ('exact_elr', 'esr_el1'):
                invalid = live | {'fault_boundary': live['fault_boundary'] | {key: 0}}
                with patch.object(field.usb, 'load', return_value=invalid), self.assertRaises(ValueError):
                    field.verify_capture(Path('.'), field.SYNDROME)
            verify.assert_called_once()

    def test_manual_menu_and_variant_boundary(self):
        self.assertNotEqual(field.SYNDROME.marker_sha, field.ICC.marker_sha)
        flags = dict(wake=True, snapshot=True, route=True, icc=True, syndrome=True)
        for bad in ({'icc': False}, {'source_probe': True}, {'status_probe': True}, {'pair': True},
                    {'clear': True}, {'mask': True}, {'route': False}):
            with self.assertRaises(ValueError):
                marker_live.build(Path('.'), **(flags | bad))
        with self.assertRaises(ValueError):
            syn.route.marker.assemble(Path('.'), probe=True, fault='icc', **flags)
        old = f'''[boot]
timeout = -1
default = "cpu-features"
[kits]
autoload = false
[[driver]]
path = "Payloads/IccMarker.efi"
[[entry]]
id = "timer-icc"
title = "{field.ICC.title}"
path = "Payloads/timer-icc.macho"
args = "window-auto=0"
confirm = "{field.ICC_CONFIRM}"
[[entry]]
id = "cpu-features"
'''
        cfg = tomllib.loads(field.menu(old, field.SYNDROME))
        self.assertEqual(cfg['boot'], {'timeout': -1, 'default': 'cpu-features'})
        self.assertFalse(cfg['kits']['autoload'])
        self.assertEqual(cfg['entry'][0]['confirm'], field.SYNDROME_CONFIRM)
        self.assertEqual(cfg['entry'][0]['args'], 'window-auto=0')
        self.assertEqual(cfg['entry'][0]['id'], 'timer-syndrome')
        self.assertEqual(cfg['driver'], [{'path': 'Payloads/SyndromeMarker.efi'}])
        self.assertEqual(field.SYNDROME.switch.prior_count, 79)
        with self.assertRaises(ValueError):
            field.menu(old.replace(field.ICC_CONFIRM, field.STATUS_CONFIRM), field.SYNDROME)
