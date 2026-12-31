from pathlib import Path
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import denali_timer_period_tcg as period
import denali_timer_snapshot as field
import denali_timer_source_tcg as source
import marker_live


class SourceTests(unittest.TestCase):
    def test_scripted_getters_order_and_error_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp).resolve()
            source.cadence.run_host(d, source.control_vectors(), source=True)
            self.assertEqual(len(source.verify_controls(d)), 41)

            def parse(name):
                return source.parse_lines((d/(name+'.txt')).read_text().splitlines()[:4])
            self.assertEqual(parse('no-timer')['period_100ns'], [None, None])
            self.assertEqual(parse('lost-v1')['interrupt_codes']['B1'], [3]*4)
            self.assertEqual(parse('get-error')['interrupt_codes']['A1'], [0, 6, 0, 0])
            self.assertEqual(parse('untouched')['interrupt_codes']['A2'], [0, 1, 7, 0])
            self.assertEqual(parse('invalid')['interrupt_codes']['B2'], [0, 1, 0, 7])
            (d/'no-v2.txt').write_bytes((d/'lost-v1.txt').read_bytes())
            with self.assertRaises(ValueError):
                source.verify_controls(d)

    def test_separate_protocols_bytes_and_windows(self):
        lines = source.expected_lines(period.brackets(), 9)
        obs = source.parse_lines(lines)
        self.assertEqual(obs['interrupt_codes'], {'A1': [1, 0, 0, 0], 'A2': [0, 1, 0, 0],
                                                  'B1': [0, 0, 1, 0], 'B2': [0, 0, 0, 1]})
        for change in (lines[:-1], lines[:3]+[lines[3].replace('01000000 00010000', '00010000 01000000')],
                       lines[:3]+source.expected_lines(period.brackets(True), 9)[3:],
                       [lines[0], lines[1], lines[2].replace('000186A0', '00000000'), lines[3]]):
            with self.assertRaises(ValueError):
                source.parse_lines(change)
        # Recompute the order check; impossible codes must still fail.
        for value in (0x00030000, 0x08080808, 0x01040206):
            head, check = lines[-1].rsplit(' ', 1)
            word = (int(check, 16) - (value-0x01000000)*33**3) & 0xffffffff
            with self.assertRaises(ValueError):
                source.parse_lines(lines[:3]+[head.replace('01000000', f'{value:08X}')+f' {word:08X}'])

    def test_incomplete_per_source_reports_never_become_disabled(self):
        obs = source.parse_lines(source.expected_lines(period.brackets(), 10))
        rows = ['G10101010'+'0'*24, '0'*11+'1'+'0'*20, '1'*16+'0'*14+'10']
        comparison = source.compare_sources(obs, rows)
        self.assertEqual(comparison['27']['firmware_enabled'], [1, 1, None, 1])
        self.assertEqual(comparison['27']['post_enable'], 0)
        self.assertEqual(comparison['27']['post_pending'], 1)
        self.assertEqual(comparison['30']['post_enable'], 1)
        for bad in (rows[:2], ['Y'+rows[0][1:], *rows[1:]], [rows[0], '0'*32, rows[2]]):
            with self.assertRaises(ValueError):
                source.compare_sources(obs, bad)

    def test_level_can_cover_two_acknowledgments_but_not_a_partial_cycle(self):
        wire = b'gicv3_redist_set_irq GICv3 redistributor 0x0 interrupt 27 level changed to '
        ack = b'gicv3_icc_iar1_read GICv3 ICC_IAR1 read cpu 0x0 value 0x1b'
        end = b'gicv3_icc_eoir_write GICv3 ICC_EOIR1 write cpu 0x0 value 0x1b'
        cval = b'arm_gt_cval_write gt_cval_write: timer 1 value '
        events = [wire+b'1', ack, end, cval+b'0x7324a80', ack, end, cval+b'0x7353880', wire+b'0']
        obs = {'changes': 1}
        self.assertEqual(source.check_irqs(events, obs), {'assertions': 1, 'ack_eoi_cval': 2})
        for i in range(len(events)):
            with self.subTest(i=i), self.assertRaises(ValueError):
                source.check_irqs(events[:i]+events[i+1:], obs)
        for bad in (ack.replace(b'1b', b'1a'), end, wire+b'1'):
            with self.assertRaises(ValueError):
                source.check_irqs([events[0], bad, *events[2:]], obs)

    def test_virt_evidence_and_predecessor(self):
        tcg = field.usb.load('evidence/denali-timer-source-tcg.json')
        self.assertEqual(tcg['field_marker_sha256'], field.ROUTE.marker_sha)
        self.assertEqual(tcg['prior_receipt_sha256'], field.SOURCE.receipt_sha)
        self.assertEqual([r['name'] for r in tcg['efi_runs']], list(source.RUNS))
        for r in tcg['efi_runs']:
            name = r['name']
            retry = name in source.pair.RETRY_RUNS
            self.assertEqual(r['sha256']['p0.efi'], source.STALE if retry else source.APP)
            if name == source.pair.EFI_REFUSE:
                self.assertNotIn('rows', r)
                continue
            self.assertEqual(r['attempt'], 2 if retry else 1)
            obs = source.parse_lines(r['console'])
            self.assertEqual(obs, r['observation'])
            self.assertEqual(source.compare_sources(obs, r['rows']), r['comparison'])
            self.assertGreaterEqual(r['firmware_trace']['ack_eoi_cval'], obs['changes'])
        live = field.usb.load(tcg['predecessor'])
        with patch.object(source, 'verify_capture') as verify:
            field.verify_capture(Path('.'), field.SOURCE)
            for key in ('observed', 'driver_sha256', 'marker_sha256', 'receipt_sha256', 'photo_sha256',
                        'observation', 'readback', 'comparison', 'lines', 'result'):
                with self.subTest(key=key), patch.object(field.usb, 'load', return_value=live | {key: ''}), \
                        self.assertRaises(ValueError):
                    field.verify_capture(Path('.'), field.SOURCE)
            verify.assert_called_once()

    def test_surface_getter_and_lookup_failures_on_both_sides(self):
        live = field.usb.load('evidence/denali-timer-source-live.json')
        obs = source.parse_lines(live['lines'])
        self.assertEqual(obs, live['observation'])
        self.assertEqual(obs['interrupt_codes'], {'A1': [6]*4, 'A2': [3]*4, 'B1': [6]*4, 'B2': [3]*4})
        self.assertEqual(obs['period_100ns'], [100000, 100000])
        self.assertEqual(obs['compare_sum'] - obs['ticks'], 3684)
        self.assertEqual(obs['offset_bounds'], [191612, 192022])
        self.assertEqual(live['offset_test'], period.offset_test(obs))
        rows = [row['decoded'] for row in live['samples']['rows']]
        self.assertEqual([int(s[-32:][::-1], 2) for s in rows], [0x1fd055, 0x800, 0xffff])
        self.assertEqual(source.compare_sources(obs, rows), live['comparison'])
        for name, value in live['comparison'].items():
            self.assertEqual(value['firmware_enabled'], [None]*4)
            self.assertEqual(value['post_enable'], 0)
            self.assertEqual(value['post_pending'], int(name == '27'))
        self.assertEqual(live['readback'], field.usb.load('evidence/denali-timer-route-live.json')['readback'])

    def test_marker_order_menu_and_rejection_of_old_confirmation(self):
        lines = ['#include "denali_marker_confirm.h"', 'MARKER LIVE: synthetic only, NOT XNU',
                 'denali_efi_gtdt (', '!MarkerConfirmed (', '  Print (L"MARKER ARMED: Expected: '+
                 'PPI27 ROUTE: entry CTLR TYPER / pending active / group enable.',
                 '  for (Attempt = 0; Attempt < 3; Attempt++) {\n    MapSize = Capacity;',
                 'denali_marker_dispatch (&Live)']
        result = marker_live.source_overlay('\n'.join(lines))
        self.assertIn(marker_live.SOURCE_LINE, result)
        self.assertEqual(result.count('source_before_map (gST->ConOut, gBS)'), 1)
        lines[3], lines[4] = lines[4], lines[3]
        with self.assertRaises(ValueError):
            marker_live.source_overlay('\n'.join(lines))
        old = f'''[boot]
timeout = -1
default = "cpu-features"
[kits]
autoload = false
[[driver]]
path = "Payloads/PeriodMarker.efi"
[[entry]]
id = "timer-period"
title = "{field.PERIOD.title}"
path = "Payloads/timer-period.macho"
args = "window-auto=0"
confirm = "{field.PERIOD_CONFIRM}"
[[entry]]
id = "cpu-features"
'''
        cfg = tomllib.loads(field.menu(old, field.SOURCE))
        self.assertEqual(cfg['entry'][0]['confirm'], field.SOURCE_CONFIRM)
        self.assertEqual(cfg['driver'], [{'path': 'Payloads/SourceMarker.efi'}])
        self.assertEqual(cfg['boot'], {'default': 'cpu-features', 'timeout': -1})
        self.assertEqual(field.SOURCE.switch.prior_count, 67)
        self.assertEqual(field.SOURCE.files & field.PERIOD.files, {field.usb.ACTIVE})
        with self.assertRaises(ValueError):
            field.menu(old.replace(field.PERIOD_CONFIRM, field.ROUTE_CONFIRM), field.SOURCE)
