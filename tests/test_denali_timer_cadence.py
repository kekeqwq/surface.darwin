from pathlib import Path
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import denali_timer_cadence_tcg as cadence
import denali_timer_pair_tcg as pair
import denali_timer_snapshot as field
import marker_live


class CadenceTests(unittest.TestCase):
    def test_sanitized_collector_and_refusals(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            self.assertEqual(len(cadence.host_controls(root)), 21)
            def parse(name):
                return cadence.parse_lines((root/(name+'.txt')).read_text().splitlines()[:3])
            fixed, variable, multiple = map(parse, ('fixed', 'variable', 'multiple'))
            self.assertTrue(fixed['all_steps_equal'])
            self.assertEqual(fixed['count_intervals'], [96000]*6)
            self.assertFalse(variable['multiples_of_min'])
            self.assertEqual(variable['count_intervals'], [96000]*6)
            self.assertEqual(variable['leads'][3], -21)
            self.assertEqual(variable['istatus_bits'], 8)
            self.assertTrue(multiple['multiples_of_min'])
            self.assertFalse(multiple['all_steps_equal'])
            self.assertEqual(parse('torn'), fixed | {'skipped': 2})
            self.assertEqual(parse('limit')['ticks'], cadence.TICKS)
            self.assertIsNone(cadence.compare_exit(variable, pair.expected('cross')))
            self.assertIsNone(cadence.compare_exit(fixed, pair.expected('disabled')))  # retry
            self.assertIsNone(cadence.compare_exit(fixed, pair.expected('high-half')))  # saturated
            self.assertTrue(cadence.compare_exit(fixed, pair.expected('cross'))['compatible_with_forward_multiples'])
            self.assertFalse(cadence.compare_exit(fixed, pair.expected('rearmed'))['compatible_with_forward_multiples'])
            (root/'masked.txt').write_bytes((root/'fixed.txt').read_bytes())
            with self.assertRaises(ValueError):
                cadence.verify_controls(root)

    def test_exact_lines_and_reconstructed_clock(self):
        # Repeated lead values are not required, even for a fixed grid.
        meta = 'CADENCE HEX DT GAP SKIP DAIF S 0000003A 00000003 00000000 00000200 00000000'
        steps = 'CADENCE D' + ' 0000000A'*6
        leads = 'CADENCE L' + ' 00000001'*6 + ' 00000003'
        self.assertEqual(cadence.parse_lines([meta, steps, leads])['count_intervals'], [10]*5+[8])
        for bad in ([steps, meta, leads], [meta, steps], [meta, steps, steps, leads],
                    [meta, steps, leads[:-1]], [meta, steps.replace('0A', '0Z'), leads],
                    [meta.replace('003A', '003B'), steps, leads], [meta.replace('0200', '0201'), steps, leads],
                    [meta.replace('00000003', '0000000B'), steps, leads], [meta, steps, leads[:-8]+'80000000'],
                    [meta, steps, leads.replace('00000001', '0000001F', 1)], [meta[:-2]+'80', steps, leads]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                cadence.parse_lines(bad)

    def test_surface_cadence_and_exit_from_one_frame(self):
        v = field.usb.load('evidence/denali-timer-cadence-live.json')
        obs = cadence.parse_lines(v['lines'])
        self.assertEqual(obs, v['observation'])
        self.assertEqual(obs['compare_steps'], [192023, 192022]*3)
        self.assertEqual(obs['leads'], [10162, 189080, 191128, 191601, 160341, 191600, 191595])
        self.assertEqual(obs['count_intervals'], [13105, 189974, 191550, 223282, 160764, 192027])
        self.assertEqual(sum(obs['count_intervals']), 970702)
        lines = [r['decoded'] for r in v['samples']['rows']]
        for line, close in zip(lines, v['samples']['close']):
            self.assertEqual(line[:-10], close['decoded'])
        self.assertEqual(pair.screen_deltas(lines), v['readback'])
        rows = tuple(int(r[-40:][::-1], 2) for r in lines)
        self.assertEqual(rows, (0x26eb141, 0x76264f4d, 0x1d9b93075))
        self.assertIsNone(cadence.compare_exit(obs, rows))
        check = cadence.step_envelope(192022, 192023, rows)
        self.assertEqual(check, v['analysis']['step_envelope'])
        self.assertEqual(check['exit_compare_change'], 23143472)
        self.assertFalse(check['fits_interval'])
        self.assertLess(120*192023, check['exit_compare_change'])
        self.assertLess(check['exit_compare_change'], 121*192022)

    def test_possible_step_sums_and_unusable_pairs(self):
        def fits(n):
            # Unchanged endpoint leads, or a compare moved backwards.
            a = pair.timer(cadence.sample(100, 500))
            b = pair.timer(cadence.sample(101, 500+n))
            return cadence.step_envelope(10, 11, (a, b, 0x175 if n else 0x17d))['fits_interval']
        for n in range(-2, 125):
            self.assertEqual(fits(n), any(10*k <= n <= 11*k for k in range(13)), n)
        for case in ('disabled', 'high-half', 'unstable-pre', 'unstable-post', 'stationary', 'backward'):
            self.assertIsNone(cadence.step_envelope(1, 2, pair.expected(case)))
        for lo, hi in ((0, 1), (2, 1), (1, 1 << 32)):
            with self.assertRaises(ValueError):
                cadence.step_envelope(lo, hi, pair.expected('cross'))
        with self.assertRaises(ValueError):
            cadence.step_envelope(1, 1, (1, 1, 0x175))

    def test_pair_and_cadence_are_distinct_versions(self):
        src = f'''[boot]
timeout = -1
default = "cpu-features"
[kits]
autoload = false
[[driver]]
path = "Payloads/PairMarker.efi"
[[entry]]
id = "timer-pair"
title = "{field.PAIR.title}"
path = "Payloads/timer-pair.macho"
args = "window-auto=0"
confirm = "{field.PAIR_CONFIRM}"
[[entry]]
id = "cpu-features"
'''
        cfg = tomllib.loads(field.menu(src, field.CADENCE))
        self.assertEqual(cfg['driver'], [{'path': 'Payloads/CadenceMarker.efi'}])
        self.assertEqual(cfg['entry'][0]['confirm'], field.CADENCE_CONFIRM)
        self.assertEqual(cfg['boot'], {'timeout': -1, 'default': 'cpu-features'})
        self.assertEqual(field.CADENCE.switch.prior_count, 55)
        self.assertEqual(field.CADENCE.files & field.PAIR.files, {field.usb.ACTIVE})
        self.assertEqual(field.CADENCE.marker_sha, field.PAIR.marker_sha)
        for bad in (src.replace('timer-pair', 'timer-route'), src.replace(field.PAIR_CONFIRM, 'confirm'),
                    src.replace('window-auto=0', 'window-auto=1')):
            with self.assertRaises(ValueError):
                field.menu(bad, field.CADENCE)
        live = field.usb.load('evidence/denali-timer-pair-live.json')
        with patch.object(cadence, 'verify_capture') as verify:
            field.verify_capture(Path('.'), field.CADENCE)
            for key in ('driver_sha256', 'receipt_sha256', 'photo_sha256'):
                with patch.object(field.usb, 'load', return_value=live | {key: '0'*64}), self.assertRaises(ValueError):
                    field.verify_capture(Path('.'), field.CADENCE)
            verify.assert_called_once()

    def test_after_m_and_before_final_map_only(self):
        lines = ['#include "denali_marker_confirm.h"', 'sample CNTV before/after EBS; terminal, NOT XNU',
                 '!MarkerConfirmed (', '  Print (L"MARKER ARMED: Expected: '+marker_live.PAIR_LINE,
                 '  for (Attempt = 0; Attempt < 3; Attempt++) {\n    MapSize = Capacity;',
                 'denali_marker_dispatch (&Live)']
        result = marker_live.cadence_overlay('\n'.join(lines))
        self.assertIn(marker_live.CADENCE_LINE, result)
        self.assertEqual(result.count('cadence_before_map ('), 1)
        for i in (2, 3, 4):
            swapped = lines[:]
            swapped[i], swapped[i+1] = swapped[i+1], swapped[i]
            with self.assertRaises(ValueError):
                marker_live.cadence_overlay('\n'.join(swapped))
