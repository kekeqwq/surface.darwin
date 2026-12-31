from pathlib import Path
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import denali_timer_cadence_tcg as cadence
import denali_timer_pair_tcg as pair
import denali_timer_period_tcg as period
import denali_timer_snapshot as field
import marker_live


class PeriodTests(unittest.TestCase):
    def test_getters_and_contiguous_coherent_brackets(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp).resolve()
            cadence.run_host(work, period.control_vectors(), period=True)
            self.assertEqual(len(period.verify_controls(work)), 39)

            def parse(name):
                return period.parse_lines((work/(name+'.txt')).read_text().splitlines()[:3])
            good, empty = parse('bracket'), parse('empty')
            self.assertEqual(good['offset_bounds'], [191998, 192001])
            self.assertEqual(good['skipped'], 1)
            self.assertEqual(empty['offset_bounds'], [192098, 192002])
            self.assertTrue(period.offset_test(good)['nominal_fits'])
            self.assertFalse(period.offset_test(empty)['positive_integer_possible'])
            self.assertIsNone(period.offset_test(parse('unchanged')))
            for key in ('zero', 'no-locate', 'null', 'get-error', 'lost', 'changed', 'not-found', 'untouched'):
                with self.subTest(key=key):
                    self.assertIsNone(period.offset_test(parse(key))['nominal_fits'])
            self.assertEqual(parse('zero')['period_100ns'], [0, 0])
            self.assertEqual(parse('lost')['period_100ns'], [100000, None])
            self.assertEqual(parse('changed')['period_100ns'], [100000, 50000])
            self.assertEqual(parse('high-word')['period_100ns'], [0x100000001]*2)
            (work/'changed.txt').write_bytes((work/'zero.txt').read_bytes())
            with self.assertRaises(ValueError):
                period.verify_controls(work)

    def test_offset_integral_boundaries(self):
        obs = {'changes': 2, 'period_100ns': [100001, 100001]}
        for lo, hi, fits in ((192000, 192000, False), (192001, 192001, True), (192002, 192002, True),
                             (192003, 192100, False), (192002, 192001, False), (-20, 0, False)):
            with self.subTest(lo=lo, hi=hi):
                test = period.offset_test(obs | {'offset_bounds': [lo, hi]})
                self.assertEqual(test['nominal_floor_ceil_ticks'], [192001, 192002])
                self.assertEqual(test['nominal_fits'], fits)
                self.assertEqual(test['positive_integer_possible'], max(1, lo) <= hi)

    def test_invalid_words_even_with_recomputed_checksum(self):
        lines = period.expected_lines(period.brackets(), 0)
        t, d, p = cadence.parse_words(lines, period.LABELS, (5, 7, 7))
        with self.assertRaises(ValueError):
            period.parse_lines([lines[0], lines[1], lines[2].replace('000186A0', '000186A1')])
        for i, value in ((0, 1), (1, 0), (3, 1), (4, 0), (5, 1), (6, 0), (7, 2), (8, 0x80000000),
                         (9, 0), (10, 0x80000000), (11, 0x7fffffff), (12, 1), (15, 7)):
            words = t+d+p
            words[i] = value
            words[-1] = -sum(words[:-1]) & pair.MAX32
            rows = [words[:5], words[5:12], words[12:]]
            with self.subTest(index=i), self.assertRaises(ValueError):
                period.parse_lines([lab+''.join(f' {n:08X}' for n in row) for lab, row in zip(period.LABELS, rows)])

    def test_qemu_results_and_predecessor(self):
        records = field.usb.load('evidence/denali-timer-period-tcg.json')['efi_runs']
        self.assertEqual([run['name'] for run in records], list(cadence.RUNS))
        for run in records:
            name = run['name']
            self.assertEqual(run['application_sha256'], pair.app_digest(name, False, period=True))
            if name == pair.EFI_REFUSE:
                self.assertEqual(run['console'], ['PERIOD STOP 00000001'])
                self.assertNotIn('exit_readback', run)
                continue
            obs = period.parse_lines(run['console'])
            self.assertEqual(obs, {k: run[k] for k in obs})
            self.assertEqual(period.offset_test(obs), run['offset_test'])
            self.assertEqual(obs['period_100ns'], [100000, 100000])
            self.assertFalse(run['offset_test']['positive_integer_possible'])
            self.assertEqual(run['exit_range'] is None, name in pair.RETRY_RUNS)
        live = field.usb.load('evidence/denali-timer-track-live.json')
        with patch.object(period, 'verify_capture') as verify:
            field.verify_capture(Path('.'), field.PERIOD)
            for key in ('photo_sha256', 'driver_sha256', 'marker_sha256', 'receipt_sha256', 'observed',
                        'lines', 'readback', 'comparison', 'observation'):
                with self.subTest(key=key), patch.object(field.usb, 'load', return_value=live | {key: ''}), \
                        self.assertRaises(ValueError):
                    field.verify_capture(Path('.'), field.PERIOD)
            verify.assert_called_once()

    def test_surface_period_window_and_same_boot_exit(self):
        live = field.usb.load('evidence/denali-timer-period-live.json')
        obs = period.parse_lines(live['lines'])
        self.assertEqual(obs, live['observation'])
        self.assertEqual(obs['period_100ns'], [100000, 100000])
        self.assertEqual(obs['offset_bounds'], [191610, 192022])
        self.assertEqual(period.offset_test(obs), live['comparison']['offset_test'])
        self.assertTrue(period.offset_test(obs)['nominal_fits'])
        self.assertEqual(obs['compare_sum'] - 192000*obs['changes'], 3642)
        lines = [row['decoded'] for row in live['samples']['rows']]
        self.assertEqual(pair.screen_deltas(lines), live['readback'])
        rows = tuple(int(s[-40:][::-1], 2) for s in lines)
        self.assertEqual(rows, (0xe20841, 0x74bb814d, 0x1d0dd4275))
        check = cadence.step_envelope(obs['step_min'], obs['step_max'], rows)
        self.assertEqual(check, live['comparison']['exit_range'])
        self.assertFalse(check['fits_interval'])
        self.assertEqual(check['exit_compare_change'], 22757305)
        self.assertLess(118*obs['step_max'], 22757305)
        self.assertLess(22757305, 119*obs['step_min'])

    def test_different_hypothetical_rearm_schedules_have_identical_endpoints(self):
        # Counterexamples, not observations inside EBS. All intentionally stop
        # updating before the final sample. No half-period setting is required.
        live = field.usb.load('evidence/denali-timer-period-live.json')
        v = live['readback']
        rows = tuple(int(r['decoded'][-40:][::-1], 2) for r in live['samples']['rows'])
        for delays in ([22]*117+[98731], [859]*61+[858]*57):
            t = 1 << 36
            end = t + v['counter_span_ticks']
            first = compare = t - v['pre_count_minus_compare_ticks']
            for delay in delays:
                reference = compare + delay
                self.assertLess(reference, end)
                compare = reference + 192000
            self.assertEqual(compare-first, v['compare_delta_ticks'])
            self.assertEqual(end-compare, 7650177)
            self.assertEqual(end-reference, 7842177)
            self.assertEqual((pair.timer(cadence.sample(t, first)), pair.timer(cadence.sample(end, compare, 5)),
                              pair.row(0x75, end-t)), rows)

    def test_only_armed_after_confirmation_before_final_map(self):
        source = f'''[boot]
timeout = -1
default = "cpu-features"
[kits]
autoload = false
[[driver]]
path = "Payloads/TrackMarker.efi"
[[entry]]
id = "timer-track"
title = "{field.TRACK.title}"
path = "Payloads/timer-track.macho"
args = "window-auto=0"
confirm = "{field.TRACK_CONFIRM}"
[[entry]]
id = "cpu-features"
'''
        cfg = tomllib.loads(field.menu(source, field.PERIOD))
        self.assertEqual(cfg['entry'][0]['confirm'], field.PERIOD_CONFIRM)
        self.assertEqual(cfg['driver'], [{'path': 'Payloads/PeriodMarker.efi'}])
        self.assertEqual(cfg['boot'], {'default': 'cpu-features', 'timeout': -1})
        self.assertEqual(field.PERIOD.switch.prior_count, 63)
        self.assertEqual(field.PERIOD.files & field.TRACK.files, {field.usb.ACTIVE})
        with self.assertRaises(ValueError):
            field.menu(source.replace(field.TRACK_CONFIRM, field.CADENCE_CONFIRM), field.PERIOD)
        lines = ['#include "denali_marker_confirm.h"', 'sample CNTV before/after EBS; terminal, NOT XNU',
                 '!MarkerConfirmed (', '  Print (L"MARKER ARMED: Expected: '+marker_live.PAIR_LINE,
                 '  for (Attempt = 0; Attempt < 3; Attempt++) {\n    MapSize = Capacity;',
                 'denali_marker_dispatch (&Live)']
        src = marker_live.cadence_overlay('\n'.join(lines), period=True)
        self.assertIn(marker_live.PERIOD_LINE, src)
        self.assertEqual(src.count('period_before_map (gST->ConOut, gBS)'), 1)
        with self.assertRaises(ValueError):
            marker_live.cadence_overlay('\n'.join(lines), period=True, track=True)
        lines[2], lines[3] = lines[3], lines[2]
        with self.assertRaises(ValueError):
            marker_live.cadence_overlay('\n'.join(lines), period=True)
