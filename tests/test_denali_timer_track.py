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
import denali_timer_track_tcg as track
import marker_live


class TrackTests(unittest.TestCase):
    def test_scripted_host_matches_batch_reduction(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp).resolve()
            cadence.run_host(work, track.control_vectors(), track=True)
            self.assertEqual(len(track.verify_controls(work)), 25)

            def parse(name):
                return track.parse_lines((work/(name+'.txt')).read_text().splitlines()[:3])
            alt = parse('alternating')
            self.assertEqual(alt['bins'], [[192023, 83], [192022, 82]])
            self.assertTrue(alt['strictly_alternating_two'])
            self.assertFalse(parse('broken')['strictly_alternating_two'])
            self.assertEqual(parse('broken')['equal_neighbors'], 2)
            self.assertEqual(parse('multiple')['compare_sum'], alt['compare_sum'])
            self.assertEqual(parse('multiple')['changes'], alt['changes']-1)
            many = parse('irregular')
            self.assertEqual((many['other_changes'], many['other_ticks']), (2, 365000))
            self.assertEqual(many['leads'], [100, -30406900])
            self.assertIsNone(track.compare_exit(many, pair.expected('cross'))['minimum_stride'])
            self.assertIsNone(track.compare_exit(parse('unchanged'), pair.expected('cross')))
            self.assertEqual(parse('limit')['ticks'], track.LIMIT)
            self.assertEqual(parse('torn')['skipped'], 2)
            self.assertEqual(parse('torn')['gap_at_first_max'], 191989)
            self.assertEqual(parse('initial-torn')['ticks'], track.TICKS)
            (work/'broken.txt').write_bytes((work/'alternating.txt').read_bytes())
            with self.assertRaises(ValueError):
                track.verify_controls(work)

    def test_checksum_and_semantic_rejections(self):
        lines = track.expected_lines(track.scripted([192023, 192022]*82+[192023]))
        t, d, h = cadence.parse_words(lines, track.LABELS, (5, 7, 7))
        self.assertEqual(track.parse_lines(lines)['changes'], 165)
        for bad in (lines[:-1], lines[::-1], [lines[0].lower(), *lines[1:]],
                    [lines[0], lines[1], lines[2][:-1]], [lines[0], lines[1], lines[2].replace('00000053', '00000052')]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                track.parse_lines(bad)

        def encoded(t, d, h):
            h = h[:6] + [-sum(t+d+h[:6]) & pair.MAX32]
            return [label+''.join(f' {v:08X}' for v in row) for label, row in zip(track.LABELS, (t, d, h))]
        for index, value in ((0, track.TICKS-1), (1, 0), (2, track.POLLS-165), (3, 1), (4, 164),
                             (5, d[0]+1), (6, 123), (7, 192022), (8, 164), (9, 192001), (10, 0x80000000),
                             (12, 192022), (13, 82), (14, 0), (15, 0), (16, 10)):
            raw = t+d+h
            raw[index] = value
            with self.subTest(index=index), self.assertRaises(ValueError):
                track.parse_lines(encoded(raw[:5], raw[5:12], raw[12:]))
        with self.assertRaises(ValueError):  # Odd-length alternation must start with the more frequent step.
            track.parse_lines(encoded(t, d, h[2:4]+h[:2]+h[4:]))

    def test_same_boot_exit_eligibility_and_efi_controls(self):
        e = field.usb.load('evidence/denali-timer-track-tcg.json')
        self.assertEqual(len(e['efi_runs']), 5)
        for run in e['efi_runs']:
            name = run['name']
            self.assertEqual(run['application_sha256'], pair.app_digest(name, False, True))
            if name == pair.EFI_REFUSE:
                self.assertEqual(run['console'], ['TRACK STOP 00000001'])
                self.assertNotIn('exit_readback', run)
                continue
            obs = track.parse_lines(run['console'])
            self.assertEqual(obs, {k: run[k] for k in obs})
            self.assertEqual(obs['step_min'], 192000)  # Only these fixture logs.
            self.assertEqual(run['comparison'] is None, name in pair.RETRY_RUNS)
            self.assertIsNone(track.compare_exit(obs, pair.expected('unstable-post')))
            self.assertIsNone(track.compare_exit(obs, pair.expected('disabled')))
            self.assertFalse(track.compare_exit(obs, pair.expected('rearmed'))['range']['fits_interval'])
            self.assertTrue(track.compare_exit(obs, pair.expected('cross'))['range']['fits_interval'])
        with self.assertRaises(ValueError):
            pair.app_digest('efi', True, True)

    def test_surface_track_full_distribution_and_same_boot_exit(self):
        live = field.usb.load('evidence/denali-timer-track-live.json')
        obs = track.parse_lines(live['lines'])
        self.assertEqual(obs, live['observation'])
        self.assertEqual(obs['bins'], [[192024, 6], [192023, 65], [192022, 65]])
        self.assertEqual(obs['other_changes'], 29)
        self.assertEqual(obs['other_ticks'], obs['other_changes'] * obs['step_min'])
        counts = sorted(obs['bins'] + [[obs['step_min'], obs['other_changes']]])
        self.assertEqual(counts, live['analysis']['observed_steps_by_size'])
        self.assertEqual(sum(n for v, n in counts), 165)
        self.assertEqual(sum(v*n for v, n in counts), 31683678)
        self.assertFalse(obs['strictly_alternating_two'])
        raw = [r['decoded'] for r in live['samples']['rows']]
        self.assertEqual(pair.screen_deltas(raw), live['readback'])
        rows = tuple(int(line[-40:][::-1], 2) for line in raw)
        self.assertEqual(rows, (0x1f8df41, 0x78292f4d, 0x1c99eca75))
        comp = track.compare_exit(obs, rows)
        self.assertEqual(comp, live['comparison'])
        self.assertIsNone(comp['minimum_stride'])
        self.assertFalse(comp['range']['fits_interval'])
        self.assertEqual(comp['range']['exit_compare_change'], 21986492)
        self.assertLess(114*obs['step_max'], 21986492)
        self.assertLess(21986492, 115*obs['step_min'])

    def test_previous_cadence_not_just_shared_marker(self):
        live = field.usb.load('evidence/denali-timer-cadence-live.json')
        with patch.object(track, 'verify_capture') as verify:
            field.verify_capture(Path('.'), field.TRACK)
            for key in ('photo_sha256', 'close_photo_sha256', 'receipt_sha256', 'driver_sha256', 'marker_sha256',
                        'observed', 'lines', 'observation', 'readback'):
                with self.subTest(key=key), patch.object(field.usb, 'load', return_value=live | {key: ''}), \
                        self.assertRaises(ValueError):
                    field.verify_capture(Path('.'), field.TRACK)
            verify.assert_called_once()

    def test_menu_and_manual_gate(self):
        prev = field.CADENCE
        src = f'''[boot]
timeout = -1
default = "cpu-features"
[kits]
autoload = false
[[driver]]
path = "Payloads/CadenceMarker.efi"
[[entry]]
id = "timer-cadence"
title = "{prev.title}"
path = "Payloads/timer-cadence.macho"
args = "window-auto=0"
confirm = "{field.CADENCE_CONFIRM}"
[[entry]]
id = "cpu-features"
'''
        menu = tomllib.loads(field.menu(src, field.TRACK))
        self.assertEqual(menu['driver'], [{'path': 'Payloads/TrackMarker.efi'}])
        self.assertEqual(menu['entry'][0]['confirm'], field.TRACK_CONFIRM)
        self.assertEqual(menu['entry'][0]['id'], 'timer-track')
        self.assertEqual(menu['boot'], {'timeout': -1, 'default': 'cpu-features'})
        self.assertEqual(field.TRACK.files & prev.files, {field.usb.ACTIVE})
        self.assertEqual(field.TRACK.switch.prior_count, 59)
        for bad in (src.replace('timer-cadence', 'timer-pair'), src.replace('window-auto=0', 'window-auto=1'),
                    src.replace(field.CADENCE_CONFIRM, field.PAIR_CONFIRM)):
            with self.assertRaises(ValueError):
                field.menu(bad, field.TRACK)
        lines = ['#include "denali_marker_confirm.h"', 'sample CNTV before/after EBS; terminal, NOT XNU',
                 '!MarkerConfirmed (', '  Print (L"MARKER ARMED: Expected: '+marker_live.PAIR_LINE,
                 '  for (Attempt = 0; Attempt < 3; Attempt++) {\n    MapSize = Capacity;',
                 'denali_marker_dispatch (&Live)']
        src = marker_live.cadence_overlay('\n'.join(lines), track=True)
        self.assertIn(marker_live.TRACK_LINE, src)
        self.assertNotIn('cadence_before_map (', src)
        self.assertEqual(src.count('track_before_map ('), 1)
        lines[2], lines[3] = lines[3], lines[2]
        with self.assertRaises(ValueError):
            marker_live.cadence_overlay('\n'.join(lines), track=True)
