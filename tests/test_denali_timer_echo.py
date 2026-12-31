from pathlib import Path
import sys
import tomllib
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import denali_timer_snapshot as field
import denali_timer_syndrome_tcg as syn
import marker_live


class EchoTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = field.usb.load('evidence/denali-timer-echo-tcg.json')
        cls.frames = cls.record['controls']
        cls.previous = field.usb.load('evidence/denali-timer-bpr-tcg.json')

    def test_repeat_separate_from_first_sample_copies(self):
        head = self.frames['priority'][:2]
        for second in range(8):
            with self.subTest(second=second):
                first = 0x1abcde
                tail = 0xc1000000 | first | (second << 21) | ((first & 3) << 27)
                obs = syn.decode(head + [f'{tail:032b}'[::-1]], echo=True)
                self.assertEqual(obs['completed'], 6)
                self.assertIsNone(obs['fault'])
                cpu = obs['ICC']
                self.assertEqual((cpu['CTLR_low21'], cpu['CTLR_low2']), (first, first & 3))
                self.assertEqual(cpu['CTLR_repeat_low3'], second)
                self.assertIs(cpu['CTLR_low3_equal'], second == (first & 7))
                self.assertNotIn('BPR1', cpu)
                self.assertNotIn('HPPIR1', cpu)
                for bit in (0, 1, 27, 28):
                    with self.assertRaises(ValueError):
                        syn.decode(head + [f'{tail ^ (1 << bit):032b}'[::-1]], echo=True)

    def test_slots_and_local_faults(self):
        self.assertEqual(list(syn.CASES), self.record['diskless_cases'])
        self.assertEqual(list(syn.REPEATS), self.record['repeated_cases'])
        for case, rows in self.frames.items():
            with self.subTest(case=case):
                prev = self.previous['controls'][case]
                if not rows:
                    self.assertEqual(rows, prev)
                    continue
                obs = syn.decode(rows, echo=True)
                cpu = obs['ICC']
                if rows[0][0] == 'G':
                    self.assertEqual(prev[:2], rows[:2])
                    self.assertEqual(cpu['CTLR_low21'], 0x8c02 if case == 'priority' else 0x8c00)
                    self.assertEqual(cpu['CTLR_repeat_low3'], 2 if case == 'priority' else 0)
                    self.assertIs(cpu['CTLR_low3_equal'], True)
                else:
                    self.assertEqual(prev, rows)
                    self.assertEqual(obs['fault'], syn.decode(prev, bpr=True)['fault'])
                    self.assertIsNone(cpu['CTLR_low21'])
                    self.assertIsNone(cpu['CTLR_repeat_low3'])
                    self.assertIsNone(cpu['CTLR_low3_equal'])
                    if obs['completed'] == 5:
                        self.assertEqual(cpu['CTLR_low2'], 0)
                        self.assertIn(obs['fault']['marker_text_offset'], [0x424, 0x428, 0x42c])
                    else:
                        self.assertIsNone(cpu['CTLR_low2'])

    def test_exactly_two_reads_on_complete_and_never_a_bpr(self):
        i = syn.icc
        flags, bits = i.CASES['priority']
        prefix = (i.setup(flags, preset_ctlr=True) + i.prefix(bits, 0x50, 1 << 27) + i.redist(0, 2) +
                  i.redist(0x10418, 0x80402010) + i.icc('PMR', 0xd0) + i.icc('RPR', 255) + i.icc('IGRPEN1', 1))
        event = i.icc('CTLR', 0x8c02)
        self.assertEqual(i.check_trace(prefix + event * 2, 'priority', echo=True)['ICC']['CTLR_repeat_low3'], 2)
        for tail in (b'', event, event * 3, event + i.icc('BPR1', 6), event + i.icc('HPPIR1', 1023),
                     event + i.icc('IAR1', 27), event + i.icc('CTLR', 2, 'write') + event):
            with self.subTest(tail=tail), self.assertRaises(ValueError):
                i.check_trace(prefix + tail, 'priority', echo=True)
        with self.assertRaises(ValueError):
            i.setup(flags, preset_ctlr=True, preset_bpr=True)

    def test_distinct_efi_controls(self):
        self.assertEqual(self.record['field_marker_sha256'], field.ECHO.marker_sha)
        self.assertEqual(self.record['handler_sha256'], self.previous['handler_sha256'])
        self.assertEqual(self.record['text_sha256'], self.previous['text_sha256'])
        self.assertEqual([v['name'] for v in self.record['efi_runs']], list(syn.source.RUNS))
        for item, prev in zip(self.record['efi_runs'], self.previous['efi_runs'], strict=True):
            name = item['name']
            self.assertEqual(item['sha256']['p0.efi'], syn.app_digest(name, echo=True))
            self.assertNotEqual(item['sha256']['p0.efi'], prev['sha256']['p0.efi'])
            if name == 'wrong-frequency':
                self.assertNotIn('rows', item)
                self.assertEqual(item['result'], prev['result'])
                continue
            self.assertEqual(item['attempt'], 2 if name in syn.pair.RETRY_RUNS else 1)
            self.assertEqual(syn.decode(item['rows'], echo=True), item['observation'])
            self.assertEqual(item['observation']['ICC']['CTLR_repeat_low3'], 0)
            self.assertEqual(item['observation']['ICC']['CTLR_low21'], 0x8c00)

    def test_surface_six_reads_and_only_three_overlap_bits(self):
        live = field.usb.load('evidence/denali-timer-echo-live.json')
        usb = field.usb.load(live['deployment'])
        self.assertEqual(live['receipt_sha256'], usb['receipt_sha256'])
        self.assertEqual(live['marker_sha256'], field.ECHO.marker_sha)
        self.assertIn('MARKER ARMED: final checks, then EBS. Expected: '+marker_live.ECHO_LINE, live['observed'])
        rows = [r['decoded'] for r in live['samples']['rows']]
        self.assertEqual([int(r[-32:][::-1], 2) for r in rows], [0x001fd055, 0x73fff800, 0xc1088400])
        obs = syn.decode(rows, echo=True)
        self.assertEqual(obs, live['observation'])
        self.assertEqual((obs['completed'], obs['fault']), (6, None))
        self.assertEqual(obs['ICC'], {'SRE_low3': 7, 'PMR': 248, 'RPR': 255, 'IGRPEN1': 0, 'CTLR_low2': 0,
                                      'CTLR_low21': 0x88400, 'CTLR_repeat_low3': 0, 'CTLR_low3_equal': True})
        ctlr = obs['ICC']['CTLR_low21']
        self.assertEqual(live['first_ctlr_fields'], {k: (ctlr >> bit) & mask for k, bit, mask in
                         [('CBPR', 0, 1), ('EOImode', 1, 1), ('PRIbits', 8, 7), ('IDbits', 11, 7),
                          ('A3V', 15, 1), ('RSS', 18, 1), ('ExtRange', 19, 1)]})
        prev = field.usb.load(live['comparison']['prior'])
        self.assertNotEqual(prev['photo_sha256'], live['photo_sha256'])
        self.assertEqual(prev['observation']['fault']['marker_text_offset'], 0x424)
        self.assertEqual(int(prev['site']['instruction_word'], 16) ^ int(live['reads'][1]['instruction_word'], 16),
                         (3 ^ 4) << 5)

    def test_equal_cyan_rows_cannot_substitute_for_the_bpr_boot(self):
        live = field.usb.load(self.record['predecessor'])
        old = field.usb.load(live['comparison']['prior'])
        self.assertEqual(live['words'], old['words'])
        self.assertEqual(field.ECHO.receipt_sha, live['receipt_sha256'])
        with patch.object(syn, 'verify_capture') as verify:
            field.verify_capture(Path('.'), field.ECHO)
            for key in ('driver_sha256', 'receipt_sha256', 'marker_sha256', 'photo_sha256', 'observed',
                        'observation', 'site'):
                with self.subTest(key=key), patch.object(field.usb, 'load', return_value=live | {key: old[key]}), \
                        self.assertRaises(ValueError):
                    field.verify_capture(Path('.'), field.ECHO)
            for key in ('instruction_word', 'instruction_le', 'macho_file_offset'):
                bad = live | {'site': live['site'] | {key: '0'}}
                with patch.object(field.usb, 'load', return_value=bad), self.assertRaises(ValueError):
                    field.verify_capture(Path('.'), field.ECHO)
            verify.assert_called_once_with(Path('.'), echo=True)

    def test_one_byte_control_and_variant_boundary(self):
        self.assertEqual(0xd538cc63 ^ 0xd538cc83, (3 ^ 4) << 5)
        with self.assertRaises(ValueError):
            syn.check_echo_delta(bytes(4096), bytes(4096))
        with self.assertRaises(ValueError):
            syn.decode(self.frames['udf-40'], bpr=True, echo=True)
        flags = dict(wake=True, snapshot=True, route=True, icc=True, syndrome=True, echo=True)
        for bad in ({'syndrome': False}, {'icc': False}, {'route': False}, {'mask': True}, {'pair': True},
                    {'bpr': True}, {'clear': True}, {'status_probe': True}, {'source_probe': True}):
            with self.assertRaises(ValueError):
                marker_live.build(Path('.'), **(flags | bad))
        with self.assertRaises(ValueError):
            syn.route.marker.assemble(Path('.'), probe=True, bpr=True, **flags)
        with self.assertRaises(ValueError):
            syn.report(Path('.'), echo=True)

    def test_only_manual_bpr_to_echo_menu(self):
        self.assertEqual(field.ECHO.switch.prior_count, 87)
        self.assertEqual(field.PREDECESSOR[field.ECHO], field.BPR)
        self.assertEqual(len(marker_live.ECHO_LINE), len(marker_live.BPR_LINE))
        old = f'''[boot]
timeout = -1
default = "cpu-features"
[kits]
autoload = false
[[driver]]
path = "Payloads/BprMarker.efi"
[[entry]]
id = "timer-bpr"
title = "{field.BPR.title}"
path = "Payloads/timer-bpr.macho"
args = "window-auto=0"
confirm = "{field.BPR_CONFIRM}"
[[entry]]
id = "cpu-features"
'''
        cfg = tomllib.loads(field.menu(old, field.ECHO))
        self.assertEqual(cfg['boot'], {'timeout': -1, 'default': 'cpu-features'})
        self.assertFalse(cfg['kits']['autoload'])
        self.assertEqual(cfg['driver'], [{'path': 'Payloads/EchoMarker.efi'}])
        self.assertEqual(cfg['entry'][0], {'id': 'timer-echo', 'title': field.ECHO.title,
                                          'path': 'Payloads/timer-echo.macho', 'args': 'window-auto=0',
                                          'confirm': field.ECHO_CONFIRM})
        with self.assertRaises(ValueError):
            field.menu(old.replace(field.BPR_CONFIRM, field.SYNDROME_CONFIRM), field.ECHO)
