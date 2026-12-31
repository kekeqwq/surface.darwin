from pathlib import Path
import sys
import tomllib
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import denali_timer_iidr_tcg as ids
import denali_timer_snapshot as field
import marker_live


class IidrTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = field.usb.load('evidence/denali-timer-iidr-tcg.json')
        cls.frames = cls.record['controls']

    def test_two_separate_raw_words_no_virt_fallback(self):
        rows = [self.frames['due'][0]] + [f'{v:032b}'[::-1] for v in (0xa50bc43b, 0x21fd3000)]
        obs = ids.decode(rows)
        self.assertEqual(obs['GICD_IIDR'], {'raw': 0xa50bc43b, 'ProductID': 0xa5, 'Variant': 11,
                                           'Revision': 12, 'Implementer': 0x43b, 'bits_23_20': 0})
        self.assertEqual(obs['GICR_IIDR'], {'raw': 0x21fd3000, 'ProductID': 0x21, 'Variant': 13,
                                           'Revision': 3, 'Implementer': 0, 'bits_23_20': 15})
        self.assertNotIn('ICC', obs)
        self.assertNotIn('PPI27_group_bit', obs)
        for bad in (rows[:2], rows+['0'*32], [rows[0], rows[1][:-1], rows[2]],
                    ['C'+rows[0][1:], *rows[1:]], ['G00001000'+rows[0][9:], *rows[1:]]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                ids.decode(bad)

    def test_all_frames_including_order_and_fault_controls(self):
        self.assertEqual(self.record['diskless_cases'], list(ids.CASES))
        self.assertEqual(self.record['repeated_cases'], list(ids.REPEATS))
        self.assertEqual(set(self.frames), set(ids.CASES))
        for case, rows in self.frames.items():
            with self.subTest(case=case):
                if case in ids.FAULTS or case == 'context':
                    self.assertIsNone(rows)
                    continue
                obs = ids.decode(rows)
                self.assertEqual(obs['WETMSIPA'], ids.CASES[case][1])
                self.assertEqual((obs['GICD_CTLR_low8'], obs['GICD_TYPER_low16']),
                                 (0x10, 0x408) if case == 'two-state' else (0x50, 8))
                self.assertEqual((obs['GICD_IIDR']['raw'], obs['GICR_IIDR']['raw']),
                                 {'high-d': (0xa5070000, 0xb642), 'high-r': (0x3123, 0x7c0d0000),
                                  'zero': (0, 0)}.get(case, (0x43b, 0x43b)))

    def test_surface_gunyah_identifiers_from_distinct_component_reads(self):
        live = field.usb.load('evidence/denali-timer-iidr-live.json')
        receipt = field.usb.load(live['deployment'])
        for key in ('marker_sha256', 'driver_sha256', 'receipt_sha256'):
            self.assertEqual(live[key], receipt[key])
        self.assertEqual(live['photo_sha256'], '7003b9b6fb573b54fb21d3dc0fb66eb092b3cb04278577ae7ef4d2e919bb6bb3')
        self.assertIn(self.record['format']['armed'], live['observed'][4])
        rows = [row['decoded'] for row in live['samples']['rows']]
        self.assertEqual([f'0x{int(row[-32:][::-1], 2):08x}' for row in rows], live['words'])
        self.assertEqual(live['words'], ['0x001fd055', '0x47000070', '0x47000070'])
        obs = ids.decode(rows)
        self.assertEqual(obs, live['observation'])
        self.assertEqual(obs['WETMSIPA'], '10101010')
        self.assertEqual([(r['register'], r['address'], r['bytes']) for r in live['reads']],
                         [('GICD_IIDR', '0x17000008', 4), ('GICR_IIDR', '0x17080004', 4)])
        for read in live['reads']:
            self.assertEqual(obs[read['register']], {'raw': ord('G') << 24 | 0x70, 'Implementer': 0x70,
                             'Revision': 0, 'Variant': 0, 'bits_23_20': 0, 'ProductID': ord('G')})
        self.assertNotIn('ICC', obs)

    def test_exact_access_order_optional_wake_no_group_or_icc(self):
        i = ids.icc
        lead = (b'arm_gt_cval_write gt_cval_write: timer 1 value 0x0\n'
                b'arm_gt_ctl_write gt_ctl_write: timer 1 value 0x1\n'
                b'gicv3_redist_set_irq GICv3 redistributor 0x0 interrupt 27 level changed to 1\n' +
                i.redist(8, 0x1000011) + i.wake() + i.redist(0x10c04, 0) + i.redist(0x10100, 0) +
                i.redist(0x10200, 1 << 27) + i.redist(0x10300, 0))
        d, r = i.dist(8, 0x43b), i.redist(4, 0x43b)
        end = i.dist(0, 0x50) + i.dist(4, 0x37a0008)
        self.assertEqual(ids.check_trace(lead+d+r+end, 'due'), (0x85055, 0x43b, 0x43b))
        for tail in (r+d, d, r, d+d+r, d+r+r, d+r+i.redist(0x10080, 0), i.dist(8, 0x43b, 'write')+r,
                     d+r.replace(b'size 4', b'size 8'), d.replace(b'secure 0', b'secure 1')+r,
                     d+i.redist(0x10004, 0x43b), i.icc('IAR1', 27)+d+r, i.redist(0x10280, 1 << 27, 'write')+d+r):
            with self.subTest(tail=tail), self.assertRaises(ValueError):
                ids.check_trace(lead+tail+end, 'due')
        for case, suffix in [('fault-d', b''), ('fault-r', d), ('fault-after', d+r)]:
            self.assertIsNone(ids.check_trace(lead+suffix, case))
            with self.assertRaises(ValueError):
                ids.check_trace(lead+suffix+end, case)

    def test_virt_efi_attempts_and_refusal(self):
        self.assertEqual([e['name'] for e in self.record['efi_runs']], list(ids.source.RUNS))
        for e in self.record['efi_runs']:
            name = e['name']
            retry = name in ids.pair.RETRY_RUNS
            self.assertEqual(e['sha256']['p0.efi'], ids.STALE if retry else ids.APP)
            if name == ids.pair.EFI_REFUSE:
                self.assertNotIn('rows', e)
                self.assertNotIn('attempt', e)
                self.assertIn('returned to BDS', e['result'])
            else:
                self.assertEqual(e['attempt'], 2 if retry else 1)
                self.assertEqual(e['console'], [])
                self.assertEqual(ids.decode(e['rows']), e['observation'])
                self.assertEqual(e['observation']['WETMSIPA'], '10000000')

    def test_previous_boot_must_be_the_green_echo(self):
        live = field.usb.load(self.record['predecessor'])
        self.assertEqual(field.IIDR.receipt_sha, live['receipt_sha256'])
        old = field.usb.load(live['comparison']['prior'])
        with patch.object(ids, 'verify_capture') as verify:
            field.verify_capture(Path('.'), field.IIDR)
            for key in ('driver_sha256', 'receipt_sha256', 'marker_sha256', 'photo_sha256', 'observed',
                        'observation', 'result', 'samples'):
                with self.subTest(key=key), patch.object(field.usb, 'load', return_value=live | {key: old[key]}), \
                        self.assertRaises(ValueError):
                    field.verify_capture(Path('.'), field.IIDR)
            bad = [live['reads'][0], live['reads'][1] | {'displayed_bits': '20:0'}]
            with patch.object(field.usb, 'load', return_value=live | {'reads': bad}), self.assertRaises(ValueError):
                field.verify_capture(Path('.'), field.IIDR)
            verify.assert_called_once_with(Path('.'))

    def test_no_mixed_modes_and_no_unverified_page(self):
        opts = dict(wake=True, snapshot=True, route=True, iidr=True)
        for bad in ({'route': False}, {'snapshot': False}, {'wake': False}, {'icc': True}, {'syndrome': True},
                    {'source_probe': True}, {'status_probe': True}, {'mask': True}, {'pair': True}, {'clear': True}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                marker_live.build(Path('.'), **(opts | bad))
        for bad in ({'icc': True}, {'mask': True}, {'route': False}, {'tcg': True, 'fault': 'group'}):
            with self.assertRaises(ValueError):
                ids.route.marker.assemble(Path('.'), probe=True, **(opts | bad))
        with self.assertRaises(ValueError):
            ids.check_page(bytes(4096))
        with self.assertRaises(ValueError):
            ids.injected(bytes(3584), 'high-d')
        with self.assertRaises(ValueError):
            ids.report(Path('.'))

    def test_only_echo_to_manual_iidr(self):
        self.assertEqual(field.IIDR.switch.prior_count, 91)
        self.assertEqual(field.PREDECESSOR[field.IIDR], field.ECHO)
        old = f'''[boot]
timeout = -1
default = "cpu-features"
[kits]
autoload = false
[[driver]]
path = "Payloads/EchoMarker.efi"
[[entry]]
id = "timer-echo"
title = "{field.ECHO.title}"
path = "Payloads/timer-echo.macho"
args = "window-auto=0"
confirm = "{field.ECHO_CONFIRM}"
[[entry]]
id = "cpu-features"
'''
        result = tomllib.loads(field.menu(old, field.IIDR))
        self.assertEqual(result['boot'], {'default': 'cpu-features', 'timeout': -1})
        self.assertFalse(result['kits']['autoload'])
        self.assertEqual(result['driver'], [{'path': 'Payloads/IidrMarker.efi'}])
        self.assertEqual(result['entry'][0], {'id': 'timer-iidr', 'title': field.IIDR.title,
                                              'path': 'Payloads/timer-iidr.macho', 'args': 'window-auto=0',
                                              'confirm': field.IIDR_CONFIRM})
        for a, b in [(field.ECHO_CONFIRM, field.BPR_CONFIRM), ('timer-echo', 'timer-bpr'), ('-1', '0'),
                     ('window-auto=0', 'window-auto=1')]:
            with self.assertRaises(ValueError):
                field.menu(old.replace(a, b), field.IIDR)
