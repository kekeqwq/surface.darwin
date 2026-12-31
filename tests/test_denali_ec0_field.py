"""Offline evidence, record semantics, and no-device deployment rehearsal."""
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import denali_ec0_bundle as bundle
import denali_ec0_control as control
import denali_ec0_photo as photo
import denali_ec0_trace as trace
import denali_ec0_usb as field
import denali_reason_usb as reason
import denali_request_control as request
import denali_request_usb as followup
import denali_timer_clear_active_usb as usb
from r0 import sha

SAMPLE = json.loads((ROOT/'evidence/denali-ec0-field-candidate.json').read_bytes())


NEXT = json.loads((ROOT/'evidence/denali-debug-request-candidate.json').read_bytes())
REASON = json.loads((ROOT/'evidence/denali-panic-reason-candidate.json').read_bytes())


class EC0Field(unittest.TestCase):
    def test_scope(self):
        self.assertEqual({k: SAMPLE['inputs'][k] for k in SAMPLE['inputs'].keys() & NEXT['inputs'].keys()},
                         NEXT['previous_revision'])
        previous = SAMPLE['inputs'] | NEXT['inputs']
        self.assertEqual({k: previous[k] for k in previous.keys() & REASON['inputs'].keys()}, REASON['previous_revision'])
        previous |= REASON['inputs']
        for name in ('method-fix', 'return-code', 'cache-counts'):
            candidate = json.loads((ROOT/f'evidence/denali-{name}-candidate.json').read_bytes())
            overlap = previous.keys() & candidate['inputs'].keys()
            self.assertEqual({k: previous[k] for k in overlap}, candidate['previous_revision'])
            previous.update(candidate['inputs'])
        for key, digest in previous.items():
            with self.subTest(path=key):
                self.assertEqual(sha(ROOT/key), digest)
        self.assertEqual(SAMPLE['manifest_sha256'], field.MANIFEST)
        self.assertEqual(SAMPLE['fileset_sha256'], bundle.FIELD_IMAGE)
        self.assertNotEqual(bundle.FIELD_IMAGE, bundle.field.vm.SPLIT_IMAGE)
        self.assertEqual(SAMPLE['stock_trustcache_sha256'], bundle.span.CACHE)
        self.assertEqual(SAMPLE['tcg_boot']['filtered_pcs'], list(map(hex, bundle.FIELD_PCS)))
        self.assertEqual(SAMPLE['tcg_boot']['fileset_sha256'], bundle.FIELD_IMAGE)
        self.assertEqual(SAMPLE['changed_units'], ['startup', 'arm_init', 'sleh', 'interface', 'image4_v2'])
        self.assertFalse(any(SAMPLE[k] for k in ('usb_staged', 'surface_executed', 'install_ready', 'erase_authorized')))

    def test_live_packet(self):
        p = ROOT/'evidence/denali-ec0-field-live.json'
        self.assertEqual(sha(p), NEXT['observed_predecessor_sha256'])
        data = json.loads(p.read_bytes())
        record = data['record']
        self.assertEqual(record['fileset_sha256'], SAMPLE['fileset_sha256'])
        self.assertEqual(record['receipt_sha256'], NEXT['previous_receipt_sha256'])
        result = trace.packet(*(int(n, 16) for n in data['packet']))
        self.assertEqual(result, {'word': 0xe7ffdeff, 'kc_offset': 0x49715a4, 'esr': 0x02000000,
                                  'observer_fpen': 3, 'saved_mode_daif': 0x3c4})
        self.assertEqual(int(record['pc'], 16), trace.BASE+result['kc_offset'])
        self.assertEqual(record['symbol'], '_DebuggerTrapWithState')
        self.assertEqual(record['tags_without_crc'], [1, 1, 0, 0])
        self.assertIn('debugger_op', data['unknown'])

    def test_request_controls(self):
        self.assertEqual(NEXT['candidate_manifest'], followup.MANIFEST)
        self.assertEqual(NEXT['fileset_sha256'], followup.bundle.REQUEST_IMAGE)
        self.assertEqual(NEXT['boot_gate']['filtered_pcs'], list(map(hex, followup.bundle.REQUEST_PCS)))
        self.assertNotEqual(NEXT['fileset_sha256'], SAMPLE['fileset_sha256'])
        self.assertEqual(NEXT['trustcache_sha256'], SAMPLE['stock_trustcache_sha256'])
        for name, row in NEXT['controls']['cases'].items():
            if name in ('idle', 'returned', 'slide', 'unknown-op'):
                self.assertIsNone(row)
                continue
            self.assertEqual(request.packet(*row['packet']), row['decoded'])
            self.assertEqual(row['decoded']['operation'], name if name in request.OPS else 'panic')
            for n in range(96):
                broken = row['packet'].copy()
                broken[n//32] ^= 1 << (n % 32)
                with self.subTest(name=name, bit=n), self.assertRaises(ValueError):
                    request.packet(*broken)
        with patch.object(followup, 'inputs', return_value=(None, None, {}, {})), \
                patch.object(usb, 'find_target', side_effect=AssertionError('real device')), self.assertRaises(ValueError):
            usb.deploy(None, None, {}, {'wrong': 1}, usb.DEBUG_REQUEST)

    def test_panic_live(self):
        file = ROOT/'evidence/denali-debug-request-live.json'
        self.assertEqual(sha(file), REASON['observed_predecessor_sha256'])
        row = json.loads(file.read_bytes())['record']
        self.assertEqual(row['receipt_sha256'], REASON['previous_receipt_sha256'])
        self.assertEqual(row['fileset_sha256'], NEXT['fileset_sha256'])
        r = request.packet(*(int(n, 16) for n in row['upper']))
        self.assertEqual((r['operation'], r['phase'], r['origin_offset'], r['text_offset']),
                         ('panic', 3, 0x25a08d4, 0x4e8489))
        self.assertTrue(r['primary_caller'] and r['format_supplied'])
        self.assertEqual(trace.packet(*(int(n, 16) for n in row['lower']))['kc_offset'], 0x49715e0)
        self.assertEqual(row['format'], '%s')
        self.assertFalse(row['runtime_argument_observed'])
        for k in ('caller', 'format'):
            self.assertEqual(row['section_locations'][k][0], 'com.apple.security.AppleImage4')

    def test_reason_controls(self):
        self.assertEqual(REASON['candidate_manifest'], reason.MANIFEST)
        self.assertEqual(REASON['fileset_sha256'], reason.bundle.REASON_IMAGE)
        self.assertEqual(REASON['boot_gate']['filtered_pcs'], list(map(hex, reason.bundle.REASON_PCS)))
        self.assertEqual(REASON['trustcache_sha256'], bundle.span.CACHE)
        rows = REASON['controls']['cases']
        self.assertEqual(rows['early']['fragment'], rows['late']['fragment'])
        self.assertEqual(rows['late']['forwarded'], 35)
        self.assertEqual(rows['long-token']['fragment'], 'DATA ? STOP')
        self.assertEqual(len(rows['truncated']['fragment']), 108)
        for name, row in rows.items():
            self.assertFalse(any(c.isdigit() for c in row['fragment']))
            if name not in ('early', 'late', 'long-token', 'truncated'):
                self.assertFalse(row['fragment'])
        with patch.object(reason, 'inputs', return_value=(None, None, {}, {})), \
                patch.object(usb, 'find_target', side_effect=AssertionError('real device')), self.assertRaises(ValueError):
            usb.deploy(None, None, {}, {'wrong': 1}, usb.PANIC_REASON)

    def test_field_receipt(self):
        r = json.loads((ROOT/'evidence/denali-ec0-field-usb.json').read_bytes())
        self.assertEqual(sha(ROOT/r['candidate']), r['candidate_sha256'])
        self.assertEqual(r['previous_receipt_sha256'], bundle.RECEIPT)
        self.assertEqual(r['manifest_sha256'], field.MANIFEST)
        self.assertEqual((r['prior_count'], r['unchanged'], r['read_only_verified']), (95, 94, 100))
        self.assertEqual(r['menu_backup'], usb.EC0_RECORD.backup)
        self.assertEqual((r['whole_bytes'], r['volume_uuid']), (usb.SIZE, usb.UUID))
        self.assertEqual(set(r['new_sha256']), bundle.FILES)
        self.assertEqual(r['new_sha256'][usb.ACTIVE], SAMPLE['menu_sha256'])
        self.assertEqual(r['new_sha256'][bundle.PAYLOAD+bundle.STEM], bundle.FIELD_IMAGE)
        self.assertEqual(r['new_sha256'][bundle.PAYLOAD+bundle.STEM+'.trustcache'], bundle.span.CACHE)
        self.assertEqual(r['new_sha256'][bundle.PAYLOAD+bundle.DRIVER], SAMPLE['new_driver_sha256'])
        self.assertTrue(r['ejected'])
        self.assertFalse(any(r[k] for k in ('hardware_execution', 'internal_media_modified', 'install_ready', 'erase_authorized')))

    def test_observer(self):
        results = SAMPLE['control']['cases']
        self.assertEqual(tuple(results), control.CASES)
        self.assertEqual(results['high']['packet'], results['high-both']['packet'])
        self.assertNotEqual(results['high']['bank_fnv32'], results['high-both']['bank_fnv32'])
        for i, name in enumerate(control.CASES):
            case = results[name]
            with self.subTest(case=name):
                self.assertEqual(control.checksum(case['packet'], case['tags']), case['bank_fnv32'])
                if i < 3:
                    self.assertEqual(trace.packet(*case['packet']), {'kc_offset': 0x4b90138, 'esr': 0x2000000,
                                     'saved_mode_daif': 0x3c4, 'observer_fpen': 3, 'word': 0 if i == 1 else 0xffffffff})
                else:
                    self.assertEqual(case['packet'], [])
        self.assertEqual(results['copy-error']['last'], 115)
        self.assertEqual(results['return']['last'], 111)
        self.assertEqual(results['unarmed']['marks'], 0)
        with self.assertRaises(ValueError):
            control.verify(b'')

    def test_photo_coordinates(self):
        width, height = 2880, 32
        raw = bytearray(54+width*height*3)
        raw[:2] = b'BM'
        struct.pack_into('<IIiiHHI', raw, 10, 54, 40, width, height, 1, 24, 0)

        def draw(x, color, w=20):
            for y in range(4, 28):
                pos = 54+3*(y*width+x)
                raw[pos:pos+3*w] = bytes.fromhex(color)[::-1]*w

        draw(128, '20e040')
        pos = 152
        words = SAMPLE['control']['cases']['high']['packet']
        for word in words:
            for byte in word.to_bytes(4, 'little'):
                for n in range(8):
                    draw(pos, '00e0ff' if byte & (1 << n) else 'ffb020')
                    pos += 24
                pos += 24
            pos += 24
        draw(pos-48, 'd040ff')
        for i in range(4):
            draw(2800+20*i, 'b04040' if i else '20e040', 16)
        centers = [(138, 138, 16), (2778, 2778, 16), (2868, 2868, 16)]
        for radius in (0, 2, 4):
            record = photo.decode(photo.bmp(raw), centers, radius)
            self.assertEqual(record['words'], words)
            self.assertEqual(record['tags_without_crc'], [1, 0, 0, 0])
        draw(152, '00e0ff')
        with self.assertRaises(ValueError):
            photo.decode(photo.bmp(raw), centers)
        with self.assertRaises(ValueError):
            photo.bmp(raw[:-1])

    def test_stage_in_temporary_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            root, overlay = base/'volume', base/'private'
            switch = usb.EC0_RECORD

            def fixture(folder, key, data):
                p = folder/key
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(data)
                return sha(p)

            old = {usb.ACTIVE: fixture(root, usb.ACTIVE, b'prior menu')}
            old.update({k: fixture(root, k, k.encode()) for k in [f'{bundle.PAYLOAD}prior-{i}' for i in range(94)]})
            files = {p: fixture(overlay, p, p.encode()) for p in bundle.FILES}
            dev = root.stat().st_dev
            sidecar = bundle.PAYLOAD+bundle.STEM+'.trustcache'
            with patch.object(usb, 'disk', side_effect=AssertionError('real media access')):
                fixture(root, sidecar, b'conflict')
                with self.assertRaises(ValueError):
                    usb.stage(root, dev, overlay, old, files, b'prior menu', switch)
                self.assertFalse((root/switch.backup).exists())
                (root/sidecar).unlink()
                replace = usb.os.replace

                def commit(source, target):
                    self.assertEqual(source, root/switch.pending)
                    self.assertEqual(target, root/usb.ACTIVE)
                    usb.verify(root, old, dev)
                    self.assertEqual((root/switch.backup).read_bytes(), b'prior menu')
                    for key in bundle.FILES-{usb.ACTIVE}:
                        self.assertEqual(sha(root/key), files[key])
                    replace(source, target)

                with patch.object(usb.os, 'replace', side_effect=commit) as changed:
                    report = usb.stage(root, dev, overlay, old, files, b'prior menu', switch)
                    changed.assert_called_once()
                self.assertEqual(len(report), 100)
                self.assertEqual(report, old | files | {switch.backup: old[usb.ACTIVE]})
                self.assertFalse((root/switch.pending).exists())
                with self.assertRaises(ValueError):
                    usb.preflight(root, dev, old, files, switch)

    def test_refuse_wrong_bundle_before_device_discovery(self):
        with patch.object(field, 'inputs', return_value=(None, None, {}, {})), \
                patch.object(usb, 'find_target', side_effect=AssertionError('premature device discovery')), \
                self.assertRaises(ValueError):
            usb.deploy(None, None, {}, {'wrong': 1}, usb.EC0_RECORD)
