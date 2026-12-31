from pathlib import Path
import sys
import tomllib
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import denali_timer_icc_tcg as icc
import denali_timer_snapshot as field
import marker_live


def rows(color, cpu, tail, first=0x001fd055):
    words = [f'{v:032b}'[::-1] for v in (first, cpu, tail)]
    words[0] = color+words[0]
    return words


class IccTests(unittest.TestCase):
    def test_synthetic_full_width_and_raw_flags(self):
        obs = icc.decode(rows('G', 0xb3c0d080, 0xdfabcdef))
        self.assertEqual(obs['WETMSIPA'], '10101010')
        self.assertEqual(obs['PFR0_GIC'], 3)
        self.assertEqual(obs['PPI27_priority'], 0x80)
        self.assertEqual((obs['GICD_RWP'], obs['GICR_RWP'], obs['PPI27_group_bit']), (1, 1, 1))
        self.assertEqual(obs['ICC'], {'SRE_low3': 3, 'PMR': 0xd0, 'RPR': 0xc0, 'IGRPEN1': 1,
                                      'CTLR_low2': 3, 'HPPIR1': 0xabcdef})

    def test_unread_fields_are_not_zeros(self):
        # A real zero is distinct from the padding after a guard or fault.
        for n in range(7):
            with self.subTest(n=n):
                obs = icc.decode(rows('G' if n == 6 else 'C', 0x11000000 if n else 0x01000000, n << 29))
                self.assertEqual(obs['completed'], n)
                self.assertEqual(list(obs['ICC'].values()), [1, 0, 0, 0, 0, 0][:n]+[None]*(6-n))
        for gic in (0, 2, 4, 15):
            self.assertEqual(icc.decode(rows('Y', gic << 24, 0))['completed'], 0)
        self.assertEqual(icc.decode(rows('Y', 0x61000000, 1 << 29))['completed'], 1)
        for invalid in (rows('C', 0x01000000, 1 << 29), rows('G', 0x11000000, 0),
                        rows('G', 0x01000000, 6 << 29), rows('Y', 0x11000000, 1 << 29),
                        rows('C', 0x11000000, (3 << 29) | 1), rows('Y', 0x61000100, 1 << 29),
                        rows('C', 0x11000000, 7 << 29), rows('C', 0x01000000, 0, 0x50),
                        rows('Y', 0, 0, 0x1010), rows('Y', 0, 0)[:2], ['G'+'0'*40]*3):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                icc.decode(invalid)

    def test_fixture_gates_and_real_virt_reports(self):
        ev = field.usb.load('evidence/denali-timer-icc-tcg.json')
        self.assertEqual(ev['diskless_cases'], list(icc.CASES))
        self.assertEqual(ev['repeated_cases'], list(icc.REPEATS))
        self.assertEqual(ev['field_marker_sha256'], field.ICC.marker_sha)
        controls = ev['controls']
        for name in ('no-forward', 'no-enable', 'reportable'):
            obs = icc.decode(controls[name])
            self.assertEqual(obs['WETMSIPA'][6:], '10')
            self.assertEqual(obs['ICC']['IGRPEN1'], 1)
            self.assertEqual(obs['ICC']['HPPIR1'], 27 if name == 'reportable' else 1023)
        self.assertIsNone(controls['fault'])
        for count, key in enumerate(('no-gic', 'no-sre', 'partial')):
            self.assertEqual(icc.decode(controls[key])['completed'], count)
        self.assertEqual([r['name'] for r in ev['efi_runs']], list(icc.source.RUNS))
        for run in ev['efi_runs']:
            retry = run['name'] in icc.pair.RETRY_RUNS
            self.assertEqual(run['sha256']['p0.efi'], icc.STALE if retry else icc.APP)
            if run['name'] == icc.pair.EFI_REFUSE:
                self.assertNotIn('rows', run)
                continue
            self.assertEqual(run['attempt'], 2 if retry else 1)
            self.assertEqual(run['console'], [])
            self.assertEqual(icc.decode(run['rows']), run['observation'])
            self.assertEqual(run['observation']['ICC']['HPPIR1'], 1023)

    def test_reject_ack_priority_drift_and_extra_writes(self):
        case = 'reportable'
        flags, bits = icc.CASES[case]
        pre = icc.setup(flags)+icc.prefix(bits, 0x52, 1 << 27)
        tail = (icc.redist(0, 2)+icc.redist(0x10418, 0x80402010)+icc.icc('PMR', 0xd0)+icc.icc('RPR', 255)+
                icc.icc('IGRPEN1', 1)+icc.icc('CTLR', 0x8c00)+icc.icc('HPPIR1', 27))
        self.assertEqual(icc.check_trace(pre+tail, case)['ICC']['HPPIR1'], 27)
        for mutation in (tail.replace(b'HPPIR1', b'IAR1'), tail.replace(b'0x80402010', b'0x10402080'),
                         tail+icc.icc('PMR', 0, 'write'), icc.redist(0x10280, 1 << 27, 'write')+tail,
                         tail+icc.icc('IAR1', 27), tail[:-1]):
            with self.assertRaises(ValueError):
                icc.check_trace(pre+mutation, case)

    def test_surface_local_exception_after_five_reads(self):
        ev = field.usb.load('evidence/denali-timer-icc-live.json')
        self.assertEqual(ev['result'], 'cyan')
        self.assertEqual(ev['marker_sha256'], field.ICC.marker_sha)
        self.assertEqual(ev['receipt_sha256'], field.usb.load('evidence/denali-timer-icc-usb.json')['receipt_sha256'])
        data = [r['decoded'] for r in ev['samples']['rows']]
        self.assertEqual(data, rows('C', 0x73fff800, 0xa1000000))
        obs = icc.decode(data)
        self.assertEqual(obs, ev['observation'])
        self.assertEqual((obs['PPI27_priority'], obs['PPI27_group_bit'], obs['GICD_RWP'], obs['GICR_RWP']),
                         (0, 1, 0, 0))
        self.assertEqual((obs['WETMSIPA'], obs['PFR0_GIC'], obs['completed']), ('10101010', 3, 5))
        self.assertEqual(obs['ICC'], {'SRE_low3': 7, 'PMR': 248, 'RPR': 255, 'IGRPEN1': 0,
                                      'CTLR_low2': 0, 'HPPIR1': None})
        self.assertIsNone(ev['fault_boundary']['esr_el1'])
        self.assertIsNone(ev['fault_boundary']['exact_elr'])
        with self.assertRaises(ValueError):
            icc.decode(rows('G', 0x73fff800, 0xa1000000))

    def test_predecessor_receipt_and_menu(self):
        live = field.usb.load('evidence/denali-timer-status-live.json')
        self.assertEqual(field.ICC.receipt_sha, live['receipt_sha256'])
        with patch.object(icc, 'verify_capture') as verify:
            field.verify_capture(Path('.'), field.ICC)
            for key in ('observed', 'driver_sha256', 'photo_sha256', 'marker_sha256', 'result', 'receipt_sha256',
                        'observation', 'lines', 'gtdt', 'WETMSIPA'):
                with self.subTest(key=key), patch.object(field.usb, 'load', return_value=live | {key: ''}), \
                        self.assertRaises(ValueError):
                    field.verify_capture(Path('.'), field.ICC)
            verify.assert_called_once()
        self.assertNotEqual(field.ICC.marker_sha, field.STATUS.marker_sha)
        flags = dict(wake=True, snapshot=True, route=True, icc=True)
        for bad in ({'source_probe': True}, {'status_probe': True}, {'pair': True}, {'mask': True}, {'route': False}):
            with self.assertRaises(ValueError):
                marker_live.build(Path('.'), **(flags | bad))
        old = f'''[boot]
timeout = -1
default = "cpu-features"
[kits]
autoload = false
[[driver]]
path = "Payloads/StatusMarker.efi"
[[entry]]
id = "timer-status"
title = "{field.STATUS.title}"
path = "Payloads/timer-status.macho"
args = "window-auto=0"
confirm = "{field.STATUS_CONFIRM}"
[[entry]]
id = "cpu-features"
'''
        cfg = tomllib.loads(field.menu(old, field.ICC))
        self.assertEqual(cfg['boot'], {'timeout': -1, 'default': 'cpu-features'})
        self.assertFalse(cfg['kits']['autoload'])
        self.assertEqual(cfg['entry'][0]['confirm'], field.ICC_CONFIRM)
        self.assertEqual(cfg['entry'][0]['args'], 'window-auto=0')
        self.assertEqual(cfg['driver'], [{'path': 'Payloads/IccMarker.efi'}])
        self.assertEqual(field.ICC.switch.prior_count, 75)
        with self.assertRaises(ValueError):
            field.menu(old.replace(field.STATUS_CONFIRM, field.SOURCE_CONFIRM), field.ICC)
