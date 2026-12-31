from pathlib import Path
import struct
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import denali_timer_pair_tcg as pair
import denali_timer_snapshot as field
from denali_handoff_marker import assemble


class TimerPairTests(unittest.TestCase):
    def test_callback_retries_and_sample_packing(self):
        with tempfile.TemporaryDirectory() as tmp:
            exe = pair.host(Path(tmp))
            for case in pair.CASES:
                with self.subTest(case=case):
                    rows = pair.decode(pair.produce(exe, case))
                    self.assertEqual(rows[2] & 3, pair.CASES[case][0])
                    self.assertEqual(rows, pair.expected(case))
        self.assertEqual(pair.expected('cross'), (0x25841, 0xc84d, 0x3207d))
        self.assertEqual(pair.expected('disabled'), (0x25841, 0xc848, 0x3206e))
        self.assertFalse(pair.expected('high-half')[2] & 8)
        self.assertEqual(pair.expected('extremes')[2] >> 8, pair.MAX32)
        self.assertEqual(pair.expected('unstable-pre')[0], 0)
        self.assertEqual(pair.expected('unstable-post')[1], 0)

    def test_corruption_invalid_attempt_bad_identity_and_flags(self):
        for case in pair.BAD:
            with self.assertRaises(ValueError):
                pair.decode(pair.invalid(case))
        a, b, d = pair.expected('cross')
        for bad in ((a | 128, b, d), (a, b & ~1, d), (a, b, d ^ 4), (a, b, d ^ 16),
                    (a, b, d ^ 32), (a, b, d ^ 64), (a, b, d + 256), (a, b, d ^ 128),
                    (a, b, d ^ 8), (a | 16, b, d), (a, b | 32, d), (a | 32, b, d)):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                pair.decode(pair.encode(bad))
        for i in range(64):
            raw = bytearray(pair.encode((a, b, d)))
            raw[i] ^= 0x80
            with self.assertRaises(ValueError):
                pair.decode(raw)

    def test_photo_difference_and_fixed_compare_control(self):
        live = field.usb.load('evidence/denali-timer-pair-live.json')
        lines = [r['decoded'] for r in live['samples']['rows']]
        observed = pair.screen_deltas(lines)
        self.assertEqual(observed, live['readback'])
        self.assertEqual(observed['CNTV_CTL_normalized'], [1, 5])
        self.assertEqual(observed['accepted_attempt'], 1)
        self.assertEqual(observed['counter_span_ticks'], 30396281)
        self.assertEqual(observed['compare_delta_ticks'], 22564173)
        self.assertFalse(observed['CVAL_equal'])
        # Counter origins are synthetic. Preserve PRE and the interval, then
        # change only POST CVAL: both paths have identical CTL and green tiles.
        for start in (1 << 32, 1 << 52):
            end = start + 30396281
            cval = start + 94020
            for post_cval in (end - 7738088, cval):
                pre = (1, cval, start, cval, 1)
                post = (5, post_cval, end, post_cval, 5)
                with patch.dict(pair.CASES, {'numeric': (1, pre, post)}):
                    rows = pair.expected('numeric')
                model = [f'{v:040b}'[::-1] for v in rows]
                model[0] = 'G' + model[0]
                fixed = cval == post_cval
                self.assertEqual(model == lines, not fixed)
                result = pair.screen_deltas(model)
                self.assertEqual(result['CNTV_CTL_normalized'], [1, 5])
                self.assertEqual(result['CVAL_equal'], fixed)
                self.assertEqual(result['compare_delta_ticks'], post_cval - cval)
                self.assertEqual(result['post_count_minus_pre_compare_ticks'], 30302261)

    def test_screen_rejects_inexact_or_inconsistent_deltas(self):
        def picture(case):
            a, b, d = pair.expected(case)
            return ['G'+f'{a:040b}'[::-1], f'{b:040b}'[::-1], f'{d:040b}'[::-1]]
        for case in ('high-half', 'extremes', 'unstable-pre', 'unstable-post', 'stationary', 'backward'):
            with self.subTest(case=case), self.assertRaises(ValueError):
                pair.screen_deltas(picture(case))
        a, b, d = picture('cross')
        for lines in ([a, b], [a, b, d[:-1]], ['Y'+a[1:], b, d], [a, b, d[:3]+'0'+d[4:]],
                      [a, b[:-1]+'?', d], [a, b, d[::-1]]):
            with self.assertRaises(ValueError):
                pair.screen_deltas(lines)
        self.assertEqual(pair.screen_deltas(picture('cross'))['compare_delta_ticks'], 0)
        self.assertEqual(pair.screen_deltas(picture('rearmed'))['compare_delta_ticks'], 1000)

    def test_three_rows_and_pixel_fences(self):
        rows = pair.expected('already')
        raw = bytearray(64*pair.STRIDE)
        for y in range(64):
            for x in range(64):
                if not (x ^ y) & 8:
                    struct.pack_into('<I', raw, y*pair.STRIDE+x*4, pair.WHITE)
        for y in range(16):
            struct.pack_into('<16I', raw, y*pair.STRIDE+64*4, *([pair.GREEN]*16))
        for index, bits in enumerate(rows):
            for y in range(index*20, index*20+16):
                for j in range(40):
                    x = (84 + j*20 if j < 8 else 264 + (j-8)*20 if j < 24 else 604 + (j-24)*20)
                    value = pair.WHITE if (bits >> j) & 1 else pair.BLUE
                    struct.pack_into('<16I', raw, y*pair.STRIDE+x*4, *([value]*16))
        self.assertEqual(pair.verify_frame(raw, rows), pair.GREEN)
        for bad in (None, rows[::-1], pair.expected('cross'), pair.expected('backward')):
            with self.assertRaises(ValueError):
                pair.verify_frame(raw, bad)
        for x, y in ((240, 0), (581, 34), (920, 55), (2879, 63), (84, 16), (88, 36), (100, 56)):
            raw[y*pair.STRIDE+x*4] = 1
            with self.assertRaises(ValueError):
                pair.verify_frame(raw, rows)
            raw[y*pair.STRIDE+x*4] = 0

    def test_efi_accepted_key_and_specific_refusal(self):
        a, b, span = pair.expected('cross')
        for n in (1, 2, 3):
            record = pair.encode((a, b, (span & ~3) | n))
            for case in pair.EFI_RUNS:
                if n == (2 if case in pair.RETRY_RUNS else 1):
                    self.assertEqual(pair.check_exit(record, case)[2] & 3, n)
                else:
                    with self.assertRaises(ValueError):
                        pair.check_exit(record, case)
        refusal = (b'Error: Image at 0005FB65000 start failed: Aborted\r\n'
                   b'BdsDxe: starting Boot0001 "UEFI Misc Device"\r\n'
                   b'BdsDxe: failed to start Boot0001 "UEFI Misc Device" from PciRoot(0x0): Aborted\r\n'
                   b'BdsDxe: starting Boot0002 "EFI Internal Shell"\r\n')
        pair.check_refusal(refusal)
        for bad in (refusal.replace(b': Aborted', b': Not Found'), refusal + b'EFI PAIR:',
                    refusal.replace(b'Boot0002', b'Boot0003'), refusal * 2):
            with self.assertRaises(ValueError):
                pair.check_refusal(bad)

    def test_no_pair_plus_irq_marker_or_fault(self):
        for flags in ({'probe': True}, {'timer': True}, {'gic': True}, {'fault': 'post', 'tcg': True},
                      {'probe': True, 'wake': True, 'snapshot': True, 'mask': True}):
            with self.assertRaises(ValueError):
                assemble(Path('.'), pair=True, **flags)

    def test_prior_route_and_explicit_menu(self):
        source = f'''[boot]
timeout = -1
default = "cpu-features"
[kits]
autoload = false
[[driver]]
path = "Payloads/RouteMarker.efi"
[[entry]]
id = "timer-route"
title = "{field.ROUTE.title}"
path = "Payloads/timer-route.macho"
args = "window-auto=0"
confirm = "{field.ROUTE_CONFIRM}"
[[entry]]
id = "cpu-features"
'''
        cfg = tomllib.loads(field.menu(source, field.PAIR))
        self.assertEqual(cfg['entry'][0]['confirm'], field.PAIR_CONFIRM)
        self.assertEqual(cfg['boot'], tomllib.loads(source)['boot'])
        self.assertEqual(field.PAIR.switch.prior_count, 51)
        self.assertEqual(field.PAIR.files & field.ROUTE.files, {field.usb.ACTIVE})
        self.assertEqual(cfg['driver'], [{'path': 'Payloads/PairMarker.efi'}])
        for prior in (source.replace('window-auto=0', ''), source.replace(field.ROUTE_CONFIRM, 'yes')):
            with self.assertRaises(ValueError):
                field.menu(prior, field.PAIR)
        live = field.usb.load('evidence/denali-timer-route-live.json')
        with patch.object(field.usb, 'load', return_value=live), patch.object(pair, 'verify_capture') as verify:
            field.verify_capture(Path('.'), field.PAIR)
            verify.assert_called_once()
            live['readback']['GICD_CTLR_low8'] = '0x50'
            with self.assertRaises(ValueError):
                field.verify_capture(Path('.'), field.PAIR)
            verify.assert_called_once()
