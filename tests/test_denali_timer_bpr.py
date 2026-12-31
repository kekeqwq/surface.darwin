from pathlib import Path
import sys
import tomllib
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import denali_timer_snapshot as field
import denali_timer_syndrome_tcg as syn
import marker_live


def replace_tail(frame, value):
    return [*frame[:2], f'{value:032b}'[::-1]]


class BprTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bundle = field.usb.load('evidence/denali-timer-bpr-tcg.json')
        cls.frames = cls.bundle['controls']
        cls.previous = field.usb.load('evidence/denali-timer-syndrome-tcg.json')

    def test_bpr_is_configuration_not_an_intid(self):
        self.assertEqual(self.bundle['diskless_cases'], list(syn.CASES))
        self.assertEqual(self.bundle['repeated_cases'], list(syn.REPEATS))
        self.assertEqual(self.bundle['field_marker_sha256'], field.BPR.marker_sha)
        for case, frame in self.frames.items():
            with self.subTest(case=case):
                old = self.previous['controls'][case]
                if not frame or frame[0][0] != 'G':
                    self.assertEqual(frame, old)
                    continue
                self.assertEqual(frame[:2], old[:2])
                self.assertEqual(frame[2][24:], old[2][24:])
                report = syn.decode(frame, bpr=True)
                self.assertEqual(report['completed'], 6)
                self.assertIsNone(report['fault'])
                cpu = report['ICC']
                self.assertNotIn('HPPIR1', cpu)
                self.assertEqual(cpu['BPR1'], 6 if case == 'priority' else 3)
                self.assertEqual(cpu['CTLR_low21'], 0x8c00)
                self.assertEqual(cpu['CTLR_low2'], 0)
        self.assertEqual(syn.decode(self.previous['controls']['reportable'])['ICC']['HPPIR1'], 27)
        with self.assertRaises(ValueError):
            syn.decode(self.previous['controls']['reportable'], bpr=True)

    def test_independent_ctlr_copies_and_all_binary_points(self):
        frame = self.frames['priority']
        for point in range(8):
            # Exercise the boundary at bit 21 and all four low-bit combinations.
            ctlr = 0x1ffffc | (point & 3)
            tail = 0xc1000000 | ((ctlr & 3) << 27) | (point << 21) | ctlr
            with self.subTest(point=point):
                cpu = syn.decode(replace_tail(frame, tail), bpr=True)['ICC']
                self.assertEqual((cpu['BPR1'], cpu['CTLR_low21'], cpu['CTLR_low2']), (point, ctlr, ctlr & 3))
                for bit in (0, 1, 27, 28):
                    with self.assertRaises(ValueError):
                        syn.decode(replace_tail(frame, tail ^ (1 << bit)), bpr=True)
        self.assertEqual(syn.decode(replace_tail(frame, 0xc1000000), bpr=True)['ICC']['BPR1'], 0)

    def test_faulting_or_skipped_reads_are_not_zero(self):
        for case in ['no-gic', 'no-sre', 'partial', *syn.INJECT]:
            with self.subTest(case=case):
                frame = self.frames[case]
                obs = syn.decode(frame, bpr=True)
                old = syn.decode(self.previous['controls'][case])
                self.assertEqual(obs['completed'], old['completed'])
                self.assertEqual(obs['fault'], old['fault'])
                self.assertIsNone(obs['ICC']['BPR1'])
                self.assertIsNone(obs['ICC']['CTLR_low21'])
                self.assertNotIn('HPPIR1', obs['ICC'])
                if case.startswith('udf-') and int(case[-2:], 16) >= 64:
                    self.assertEqual(obs['completed'], 5)
                    self.assertEqual(obs['ICC']['CTLR_low2'], 0)
                    self.assertEqual(obs['fault']['marker_text_offset'], 0x3e4 + int(case[-2:], 16))
        with self.assertRaises(ValueError):
            syn.icc.decode(self.frames['udf-40'], bpr=True)
        with self.assertRaises(ValueError):
            syn.decode(replace_tail(self.frames['no-sre'], 0x21200000), bpr=True)

    def test_bpr_trace_rejects_old_reads_writes_and_retries(self):
        i = syn.icc
        flags, bits = i.CASES['priority']
        event = i.icc('BPR1', 6)
        prefix = (i.setup(flags, preset_bpr=True) + i.prefix(bits, 0x50, 1 << 27) + i.redist(0, 2) +
                  i.redist(0x10418, 0x80402010) + i.icc('PMR', 0xd0) + i.icc('RPR', 255) +
                  i.icc('IGRPEN1', 1) + i.icc('CTLR', 0x8c00))
        self.assertEqual(i.check_trace(prefix + event, 'priority', bpr=True)['ICC']['BPR1'], 6)
        for tail in (b'', event * 2, i.icc('BPR1', 3), i.icc('BPR1', 6, 'write') + event,
                     i.icc('HPPIR1', 1023), i.icc('IAR1', 27) + event, i.icc('HPPIR1', 27) + event):
            with self.subTest(tail=tail), self.assertRaises(ValueError):
                i.check_trace(prefix + tail, 'priority', bpr=True)
        with self.assertRaises(ValueError):
            i.check_trace(prefix + event, 'priority')
        with self.assertRaises(ValueError):
            syn.check_bpr_page(bytes(4096))

    def test_independent_efi_app_with_stale_key_controls(self):
        self.assertEqual([v['name'] for v in self.bundle['efi_runs']], list(syn.source.RUNS))
        for new, old in zip(self.bundle['efi_runs'], self.previous['efi_runs'], strict=True):
            name = new['name']
            self.assertEqual(new['sha256']['p0.efi'], syn.app_digest(name, True))
            self.assertNotEqual(new['sha256']['p0.efi'], old['sha256']['p0.efi'])
            if name == 'wrong-frequency':
                self.assertNotIn('rows', new)
                self.assertEqual(new['result'], old['result'])
                continue
            self.assertEqual(new['attempt'], 2 if name in syn.pair.RETRY_RUNS else 1)
            self.assertEqual(new['rows'][:2], old['rows'][:2])
            self.assertEqual(syn.decode(new['rows'], bpr=True), new['observation'])
            self.assertEqual(new['observation']['ICC']['BPR1'], 7)
            self.assertEqual(new['observation']['ICC']['CTLR_low21'], 0x8c00)

    def test_surface_same_pixels_but_different_mrs(self):
        ev = field.usb.load('evidence/denali-timer-bpr-live.json')
        prev = field.usb.load(ev['comparison']['prior'])
        self.assertNotEqual(ev['photo_sha256'], prev['photo_sha256'])
        self.assertIn('MARKER ARMED: final checks, then EBS. Expected: '+marker_live.BPR_LINE, ev['observed'])
        self.assertEqual(ev['receipt_sha256'], field.usb.load(ev['deployment'])['receipt_sha256'])
        self.assertEqual(ev['marker_sha256'], field.BPR.marker_sha)
        rows = [r['decoded'] for r in ev['samples']['rows']]
        self.assertEqual(rows, [r['decoded'] for r in prev['samples']['rows']])
        self.assertEqual([int(r[-32:][::-1], 2) for r in rows], [0x001fd055, 0x02000000, 0xa173f840])
        obs = syn.decode(rows, bpr=True)
        self.assertEqual(obs, ev['observation'])
        self.assertEqual(obs['completed'], 5)
        self.assertEqual(obs['fault'], prev['observation']['fault'])
        self.assertEqual(obs['fault']['marker_text_offset'], 0x424)
        self.assertEqual(obs['ICC'], {'SRE_low3': 7, 'PMR': 248, 'RPR': None, 'IGRPEN1': 0,
                                      'CTLR_low2': 0, 'BPR1': None, 'CTLR_low21': None})
        self.assertEqual(ev['site']['macho_file_offset'], '0x624')
        self.assertEqual(int.from_bytes(bytes.fromhex(ev['site']['instruction_le']), 'little'), 0xd538cc63)
        self.assertEqual(prev['site']['instruction_word'], '0xd538cc42')

    def test_requires_exact_syndrome_boot(self):
        live = field.usb.load(self.bundle['predecessor'])
        self.assertEqual(field.BPR.receipt_sha, live['receipt_sha256'])
        with patch.object(syn, 'verify_capture') as verify:
            field.verify_capture(Path('.'), field.BPR)
            for key in ('driver_sha256', 'receipt_sha256', 'marker_sha256', 'photo_sha256', 'result',
                        'observed', 'observation', 'gtdt', 'hardware_execution'):
                with self.subTest(key=key), patch.object(field.usb, 'load', return_value=live | {key: ''}), \
                        self.assertRaises(ValueError):
                    field.verify_capture(Path('.'), field.BPR)
            for key in ('instruction_word', 'macho_file_offset'):
                wrong = live | {'site': live['site'] | {key: '0'}}
                with patch.object(field.usb, 'load', return_value=wrong), self.assertRaises(ValueError):
                    field.verify_capture(Path('.'), field.BPR)
            verify.assert_called_once_with(Path('.'), bpr=True)

    def test_distinct_manual_menu_and_build_flags(self):
        self.assertEqual(field.BPR.switch.prior_count, 83)
        self.assertEqual(field.PREDECESSOR[field.BPR], field.SYNDROME)
        self.assertNotEqual(field.SYNDROME.marker_sha, field.BPR.marker_sha)
        self.assertEqual(len(marker_live.BPR_LINE), len(marker_live.SYNDROME_LINE))
        flags = dict(wake=True, snapshot=True, route=True, icc=True, syndrome=True, bpr=True)
        for bad in ({'syndrome': False}, {'icc': False}, {'route': False}, {'mask': True}, {'pair': True},
                    {'source_probe': True}, {'clear': True}, {'status_probe': True}):
            with self.assertRaises(ValueError):
                marker_live.build(Path('.'), **(flags | bad))
        with self.assertRaises(ValueError):
            syn.route.marker.assemble(Path('.'), probe=True, **(flags | {'syndrome': False}))
        old = f'''[boot]
timeout = -1
default = "cpu-features"
[kits]
autoload = false
[[driver]]
path = "Payloads/SyndromeMarker.efi"
[[entry]]
id = "timer-syndrome"
title = "{field.SYNDROME.title}"
path = "Payloads/timer-syndrome.macho"
args = "window-auto=0"
confirm = "{field.SYNDROME_CONFIRM}"
[[entry]]
id = "cpu-features"
'''
        cfg = tomllib.loads(field.menu(old, field.BPR))
        self.assertEqual(cfg['boot'], {'timeout': -1, 'default': 'cpu-features'})
        self.assertFalse(cfg['kits']['autoload'])
        self.assertEqual(cfg['driver'], [{'path': 'Payloads/BprMarker.efi'}])
        self.assertEqual(cfg['entry'][0], {'id': 'timer-bpr', 'title': field.BPR.title,
                                          'path': 'Payloads/timer-bpr.macho', 'args': 'window-auto=0',
                                          'confirm': field.BPR_CONFIRM})
        with self.assertRaises(ValueError):
            field.menu(old.replace(field.SYNDROME_CONFIRM, field.ICC_CONFIRM), field.BPR)
