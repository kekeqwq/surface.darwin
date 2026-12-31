from pathlib import Path
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import denali_timer_status_tcg as status
import denali_timer_snapshot as field
import marker_live


class StatusTests(unittest.TestCase):
    def test_guarded_abi_and_refusals(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp).resolve()
            status.host(work)
            self.assertEqual(len(status.verify_controls(work)), 29)
            for case in ('wide', 'prefix', 'suffix'):
                self.assertEqual((work/(case+'.txt')).read_bytes().splitlines()[0], b'STATUS STOP 00000002')
            path = work/'output5.txt'
            path.write_bytes(path.read_bytes().replace(b'RESULT 0', b'RESULT 1'))
            with self.assertRaises(ValueError):
                status.verify_controls(work)

    def test_lookup_and_getter_failures_are_not_enables(self):
        def read(name):
            return status.parse_lines(status.expected(name)[0])
        report = read('unsupported')
        self.assertEqual(report['v1']['locate_status'], 0)
        self.assertEqual(report['v2'], {'code': 2, 'locate_status': 0x800000000000000e,
                                        'calls': [], 'ppi27_boolean_agreement': None})
        self.assertEqual([c['status'] for c in report['v1']['calls']], [0x8000000000000003]*6)
        self.assertEqual([c['output'] for c in report['v1']['calls']], [255]*4+[0, 1])
        self.assertIsNone(read('no-locator')['v1']['locate_status'])
        self.assertEqual(read('lookup-warning')['v1']['locate_status'], 3)
        self.assertEqual(read('full-width')['v1']['calls'][-1]['status'], 0xc123456780000008)
        for case in ('unsupported', 'warning', 'not-found', 'device-error', 'denied',
                     'no-getter', 'not-ready', 'untouched', 'invalid-byte', 'different'):
            with self.subTest(case=case):
                self.assertIsNone(read(case)['v1']['ppi27_boolean_agreement'])
        agree = read('sentinel-rejected')['v1']
        self.assertEqual(agree['ppi27_boolean_agreement'], 1)
        self.assertEqual([c['status'] for c in agree['calls']], [0x8000000000000002]*4+[0, 0])
        self.assertEqual(read('only-v2')['v2']['ppi27_boolean_agreement'], 1)
        self.assertEqual(read('only-v2')['v1']['calls'], [])

    def test_zero_requires_live_successful_calls(self):
        # Unlike an absent interface, two successful interfaces that fill
        # every output with zero yield valid disabled reports.
        lines = [status.LABELS[0]+' 00000000'*6, *(label+' 00000000'*7 for label in status.LABELS[1:])]
        for protocol in status.parse_lines(lines).values():
            self.assertEqual(protocol['ppi27_boolean_agreement'], 0)
            self.assertEqual(len(protocol['calls']), 6)
            self.assertEqual(protocol['calls'][-1], {'source': 27, 'initial': 1, 'status': 0, 'output': 0})

    def test_grammar_checksum_and_placeholder_rules(self):
        lines = status.expected('unsupported')[0]
        for invalid in (lines[:-1], lines[::-1], [lines[0].lower(), *lines[1:]],
                        [lines[0], lines[1].replace('80000000', '00000000', 1), *lines[2:]],
                        [*lines[:3], lines[3]+' ', lines[4]]):
            with self.assertRaises(ValueError):
                status.parse_lines(invalid)
        for i, j, word in ((0, 4, 0x10200), (0, 4, 0x204), (0, 4, 0x300), (0, 4, 0x205),
                           (0, 0, 0x80000000), (1, 6, 0x01ffffff), (3, 2, 1), (4, 6, 1)):
            with self.subTest(row=i, column=j, value=word):
                # Invalid fields even after restoring the checksum.
                values = status.cadence.parse_words(lines, status.LABELS, (6, 7, 7, 7, 7))
                values[i][j] = word
                total = 0
                for w in values[0][:5]+sum(values[1:], []):
                    total = 33*total+w
                values[0][-1] = -total & 0xffffffff
                altered = [key+''.join(f' {n:08X}' for n in row) for key, row in zip(status.LABELS, values)]
                with self.assertRaises(ValueError):
                    status.parse_lines(altered)

    def test_captured_efi_and_source_predecessor(self):
        tcg = field.usb.load('evidence/denali-timer-status-tcg.json')
        self.assertEqual(tcg['field_marker_sha256'], field.ROUTE.marker_sha)
        self.assertEqual(tcg['prior_receipt_sha256'], field.STATUS.receipt_sha)
        self.assertEqual(tcg['controls'], list(status.CASES))
        self.assertEqual([r['name'] for r in tcg['efi_runs']], list(status.source.RUNS))
        for run in tcg['efi_runs']:
            retry = run['name'] in status.pair.RETRY_RUNS
            self.assertEqual(run['sha256']['p0.efi'], status.STALE if retry else status.APP)
            if run['name'] == status.pair.EFI_REFUSE:
                self.assertNotIn('rows', run)
                continue
            self.assertEqual(run['attempt'], 2 if retry else 1)
            self.assertEqual(status.parse_lines(run['console']), run['observation'])
            for p in run['observation'].values():
                self.assertEqual([c['source'] for c in p['calls']], [26, 27, 29, 30, 27, 27])
                self.assertEqual([c['initial'] for c in p['calls']], [255]*4+[0, 1])
                self.assertEqual(p['ppi27_boolean_agreement'], 1)
        live = field.usb.load(tcg['predecessor'])
        self.assertEqual(live['receipt_sha256'], field.STATUS.receipt_sha)
        with patch.object(status, 'verify_capture') as verify:
            field.verify_capture(Path('.'), field.STATUS)
            for key in ('observed', 'driver_sha256', 'marker_sha256', 'receipt_sha256', 'photo_sha256',
                        'gtdt', 'WETMSIPA', 'offset_test', 'observation', 'comparison', 'lines', 'result'):
                with self.subTest(key=key), patch.object(field.usb, 'load', return_value=live | {key: ''}), \
                        self.assertRaises(ValueError):
                    field.verify_capture(Path('.'), field.STATUS)
            verify.assert_called_once()

    def test_surface_raw_status_and_post_exit_tiles(self):
        live = field.usb.load('evidence/denali-timer-status-live.json')
        obs = status.parse_lines(live['lines'])
        self.assertEqual(obs, live['observation'])
        self.assertEqual(live['lines'], status.expected('unsupported')[0])
        self.assertEqual(obs['v1']['locate_status'], 0)
        self.assertEqual([c['source'] for c in obs['v1']['calls']], [26, 27, 29, 30, 27, 27])
        self.assertEqual([c['status'] for c in obs['v1']['calls']], [0x8000000000000003]*6)
        self.assertEqual([(c['initial'], c['output']) for c in obs['v1']['calls'] if c['source'] == 27],
                         [(255, 255), (0, 0), (1, 1)])
        self.assertEqual(obs['v2']['locate_status'], 0x800000000000000e)
        self.assertEqual(obs['v2']['calls'], [])
        for protocol in obs.values():
            self.assertIsNone(protocol['ppi27_boolean_agreement'])
        rows = [row['decoded'] for row in live['samples']['rows']]
        self.assertEqual(rows[0][:9], 'G10101010')
        self.assertEqual([int(row[-32:][::-1], 2) for row in rows], [0x1fd055, 0x800, 0xffff])
        self.assertEqual(rows[0][6:9], rows[2][27]+rows[1][11]+rows[1][27])
        for name in ('source', 'route'):
            older = field.usb.load(f'evidence/denali-timer-{name}-live.json')
            self.assertNotEqual(live['photo_sha256'], older['photo_sha256'])
            self.assertNotEqual(live['driver_sha256'], older['driver_sha256'])
            self.assertEqual(live['readback'], older['readback'])

    def test_route_only_manual_gate_and_menu(self):
        flags = dict(wake=True, snapshot=True, route=True, status_probe=True)
        for bad in ({'source_probe': True}, {'pair': True}, {'mask': True}, {'route': False}, {'period': True}):
            with self.assertRaises(ValueError):
                marker_live.build(Path('.'), **(flags | bad))
        old = f'''[boot]
timeout = -1
default = "cpu-features"
[kits]
autoload = false
[[driver]]
path = "Payloads/SourceMarker.efi"
[[entry]]
id = "timer-source"
title = "{field.SOURCE.title}"
path = "Payloads/timer-source.macho"
args = "window-auto=0"
confirm = "{field.SOURCE_CONFIRM}"
[[entry]]
id = "cpu-features"
'''
        cfg = tomllib.loads(field.menu(old, field.STATUS))
        self.assertEqual(cfg['boot'], {'timeout': -1, 'default': 'cpu-features'})
        self.assertEqual(cfg['kits'], {'autoload': False})
        self.assertEqual(cfg['entry'][0]['confirm'], field.STATUS_CONFIRM)
        self.assertEqual(cfg['entry'][0]['args'], 'window-auto=0')
        self.assertEqual(cfg['driver'], [{'path': 'Payloads/StatusMarker.efi'}])
        self.assertEqual(field.STATUS.switch.prior_count, 71)
        self.assertEqual(field.STATUS.files & field.SOURCE.files, {field.usb.ACTIVE})
        with self.assertRaises(ValueError):
            field.menu(old.replace(field.SOURCE_CONFIRM, field.ROUTE_CONFIRM), field.STATUS)
