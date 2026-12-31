import json
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import denali_timer_notify_tcg as notify


def fixture(record):
    data = bytearray(800)
    count = 0
    for i, sample in enumerate(record['attempts']):
        for j, name in enumerate(notify.STAGES):
            if name in sample:
                count += 1
                struct.pack_into('<8Q', data, 32+64*(4*i+j), 1, count, 1, *sample[name])
    struct.pack_into('<4Q', data, 0, 0, 0, count, record['accepted_attempt'])
    return data, tuple(int(s[::-1], 2) for s in record['rows'])


class NotifyTests(unittest.TestCase):
    records = json.loads((notify.ROOT/'evidence/denali-timer-notify-tcg.json').read_text())['efi']

    def test_real_virt_retries_never_splice(self):
        for case in notify.pair.EFI_RUNS:
            r = self.records[case]
            self.assertEqual(r['sha256']['p0.efi'], notify.pair.app_digest(case, False, notify=True))
            data, rows = fixture(r)
            result = notify.decode(data, rows)
            self.assertEqual(result, {k: r[k] for k in result})
            retry = case in notify.pair.RETRY_RUNS
            self.assertEqual(result['first_attempt_segments'] is None, retry)
            self.assertEqual(len(result['attempts']), 2 if retry else 1)
            if retry:
                self.assertEqual(tuple(result['attempts'][0]), ('PRE', 'BEFORE'))
            self.assertEqual(tuple(result['attempts'][-1]), notify.STAGES)
        with self.assertRaises(ValueError):
            notify.pair.app_digest('efi', False, notify=True, period=True)

    def test_missing_before_on_retry_is_not_backfilled(self):
        record = self.records['stale']
        first, final = record['attempts']
        data, rows = fixture(record | {'attempts': [first, {k: v for k, v in final.items() if k != 'BEFORE'}]})
        result = notify.decode(data, rows)
        self.assertNotIn('BEFORE', result['attempts'][1])
        self.assertIsNone(result['first_attempt_segments'])

    def test_reject_corruption_out_of_order_and_stray_samples(self):
        data, rows = fixture(self.records['efi'])
        for offset in (0, 8, 16, 24, 32, 32+64+8, 32+128+16, 32+192+32, 32+256):
            bad = data.copy()
            bad[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                notify.decode(bad, rows)
        with self.assertRaises(ValueError):
            notify.decode(data, (rows[0]+256, rows[1]+256, rows[2]))
        with self.assertRaises(ValueError):
            notify.decode(data[:-1], rows)
