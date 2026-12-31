"""Only data fixtures: no QEMU, private build inputs, USB discovery or device writes."""
import binascii
import copy
import hashlib
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import denali_c2_dry as dry
import denali_method_live as previous
import denali_method_tcg as method
import denali_method_usb as fix
import denali_return_control as control
import denali_return_live as live
import denali_return_pins as pins
import denali_return_record as record
import denali_return_usb as field
import denali_timer_clear_active_usb as usb
from denali_ec0_control import checksum
from r0 import sha


def load(tag):
    return json.loads((ROOT/f'evidence/denali-{tag}.json').read_bytes())


def evidence(tag):
    return sha(ROOT/f'evidence/denali-{tag}.json')


CANDIDATE = load('return-code-candidate')
SIM = load('return-tcg')


class Method(unittest.TestCase):
    def test_lineage(self):
        m, obs = load('method-fix-candidate'), load('method-fix-live')
        self.assertEqual(m['observed_predecessor_sha256'], evidence('panic-reason-live'))
        self.assertEqual(m['tcg_comparison_sha256'], evidence('method-tcg'))
        self.assertEqual(m['previous_receipt_sha256'], load('panic-reason-live')['record']['receipt_sha256'])
        self.assertEqual(m['manifest_sha256'], fix.MANIFEST)
        self.assertEqual(obs['candidate_sha256'], evidence('method-fix-candidate'))
        self.assertEqual(obs['usb_evidence_sha256'], evidence('method-fix-usb'))
        row = obs['record']
        self.assertEqual(row['receipt_sha256'], load('method-fix-usb')['receipt_sha256'])
        self.assertEqual(row['fileset_sha256'], load('panic-reason-live')['record']['fileset_sha256'])
        self.assertEqual(row['photos'], previous.PINS)
        self.assertEqual(row['label'], 'S111')
        self.assertEqual(row['tags_without_crc'], [1, 1, 0, 1])
        self.assertIsNone(row['return_code'])
        self.assertFalse(row['v2_observed_by_halt'])
        self.assertEqual(previous.font()[(15, 16, 16, 14, 1, 1, 30)], 'S')
        self.assertEqual(previous.font()[(4, 12, 4, 4, 4, 4, 14)], '1')
        with self.assertRaises(ValueError):
            previous.decode(lambda x, y: (180, 180, 180))
        for item in (m, obs, SIM, CANDIDATE):
            self.assertFalse(item['install_ready'] or item['erase_authorized'])

    def test_profile_projection(self):
        key, value = method.KEY, method.VALUE
        seed = bytes(range(256))
        tree = {'': {'name': b'device-tree\0'}, '/chosen': {'name': b'chosen\0', key: value, 'random-seed': seed}}
        data = method.encode(tree)
        self.assertEqual(method.project(data, 'profile'), data)
        for case in ('appended', 'omitted'):
            result = method.project(data, case)
            self.assertNotEqual(data, result)
            chosen = method.adt.decode(result)['/chosen']
            self.assertEqual(chosen['random-seed'], seed)
            self.assertEqual(chosen.get(key), value if case == 'appended' else None)
        for bad in (value[:-1], b'sha2-256\0', value+b'\0'):
            tree['/chosen'][key] = bad
            with self.assertRaises(ValueError):
                method.project(method.encode(tree), 'appended')
        tree['/chosen'][key] = tree[''][key] = value
        with self.assertRaises(ValueError):
            method.project(method.encode(tree), 'profile')
        for pair in ((11544, 10344), (11592, 10296), (11592, 10344.0), (14592, 10344), (0, 0)):
            with self.assertRaises(ValueError):
                dry.geometry(*pair)
        self.assertNotEqual(dry.geometry(11544, 10296), dry.geometry(11592, 10344))

    def test_control_chronology(self):
        evidence = load('method-tcg')
        results = evidence['results']
        self.assertEqual(hashlib.sha256((json.dumps(results, indent=2, sort_keys=True)+'\n').encode()).hexdigest(),
                         fix.bundle.LEDGER_PIN)
        method.compare(results)
        for case, events in evidence['filtered_trace_indices_from_first_phase'].items():
            self.assertIn(case, ('appended', 'profile'))
            self.assertLess(events[method.trace.PHASE][-1], events['_image4_v2_interface_register'][0])
        for k, field_name, value in (('omitted', 'db_op', 0), ('omitted', 'formatted', ''),
                                     ('profile', 'qemu_pid', results['appended']['qemu_pid']),
                                     ('appended', 'phase_events', []), ('profile', 'endpoint', 'panic'),
                                     ('appended', 'files_normalized', results['profile']['files_normalized'])):
            bad = copy.deepcopy(results)
            bad[k][field_name] = value
            with self.assertRaises(ValueError):
                method.compare(bad)


class ReturnCode(unittest.TestCase):
    def test_deployed_receipt(self):
        staged = load('return-code-usb')
        prior = load('method-fix-usb')
        self.assertEqual(staged['prior_usb_sha256'], evidence('method-fix-usb'))
        self.assertEqual(staged['prior_receipt_sha256'], prior['receipt_sha256'])
        self.assertEqual(staged['candidate_sha256'], evidence('return-code-candidate'))
        self.assertEqual(staged['manifest_sha256'], field.MANIFEST)
        self.assertEqual(staged['detach_sha256'], evidence('return-code-usb-detach'))
        self.assertEqual(load('return-code-usb-detach')['attempt_1_sha256'], evidence('return-code-usb-attempt-1'))
        self.assertTrue(staged['reconnect']['new_usb_session'])
        self.assertFalse(staged['reconnect']['whole_hub_reset'] or staged['reconnect']['load_medium_sent'])
        self.assertEqual(staged['manual_entry'], field.bundle.TITLE)
        old, new = prior['new_sha256'], staged['overlay_sha256']
        self.assertEqual(new, CANDIDATE['manifest']['files'])
        self.assertEqual(set(old) & set(new), {usb.ACTIVE})
        self.assertEqual(staged['usb_rollback'], usb.RETURN_CODE.backup)
        self.assertEqual(staged['rollback_sha256'], old[usb.ACTIVE])
        final = old | new | {usb.RETURN_CODE.backup: old[usb.ACTIVE]}
        self.assertEqual((len(old), len(final), len(old)-1), (115, 120, 114))
        self.assertEqual((staged['prior_count'], staged['read_only_verified'], staged['unchanged_nonmenu']), (115, 120, 114))
        self.assertNotIn(usb.RETURN_CODE.pending, final)
        # Reconstruct the exact ordered private receipt from the public predecessor and delta.
        fields = staged['receipt_fields']
        self.assertEqual((fields['volume_uuid'], fields['whole_bytes']), (usb.UUID, usb.SIZE))
        self.assertEqual(Path(fields['local_rollback']).name, Path(usb.RETURN_CODE.backup).name)
        self.assertFalse(staged['erase_authorized'] or staged['install_ready'])
        for item in (staged, fields):
            self.assertTrue(item['ejected'])
            self.assertFalse(item['hardware_execution'] or item['internal_media_modified'])
        receipt = {'before_sha256': old, 'read_only_remount_sha256': final} | fields
        actual = hashlib.sha256((json.dumps(receipt, indent=2)+'\n').encode()).hexdigest()
        self.assertEqual(actual, staged['receipt_sha256'])
        self.assertEqual(actual, '2ee04147a9509d048a1c3126f0ec94ed253e76ae9c881f16744cb2968637f1f0')

    def test_field_observation(self):
        doc = load('return-code-live')
        row = doc['record']
        self.assertEqual(doc['candidate_sha256'], evidence('return-code-candidate'))
        self.assertEqual(doc['usb_evidence_sha256'], evidence('return-code-usb'))
        self.assertEqual(doc['decoder_sha256'], sha(ROOT/'tools/denali_return_live.py'))
        self.assertEqual(doc['decode_sha256'], hashlib.sha256((json.dumps(row, indent=2)+'\n').encode()).hexdigest())
        self.assertEqual(row['receipt_sha256'], load('return-code-usb')['receipt_sha256'])
        self.assertEqual(row['fileset_sha256'], pins.IMAGE)
        self.assertEqual(row['photos'], live.PHOTOS)
        self.assertEqual(row['runtime_rebuild_sha256'], live.TRUST_OBJECT)
        self.assertEqual(doc['link_lists_sha256'], list(live.LINKS))
        self.assertEqual(row['words'], [0xd1abffff, 0, 0xff2e9250])
        self.assertEqual(record.packet(*row['words']), {'step': 46, 'phase_on_return': 11, 'phase': 15,
                         'result_u32': 0, 'load_requests': 255, 'load_returns': 255})
        self.assertEqual(row['label'], 'S046')
        self.assertEqual(row['crc16'], 0x9250)
        self.assertTrue(row['label_matches'] and doc['surface_executed'])
        self.assertFalse(row['observed_amfi_register_call'] or doc['system_booted'] or
                         doc['install_ready'] or doc['erase_authorized'] or doc['measurement']['bit_repair'])
        self.assertIsNone(row['individual_load_results'])
        self.assertIsNone(row['static_cache_modules_loaded'])

    def test_independent_field_sampling(self):
        # No private images or expected result in the decoder. Test a nonzero return too.
        glyphs = {ch: glyph for glyph, ch in previous.font().items()}
        cells = {}
        for ch, (x, y) in zip('S046', live.CENTERS, strict=True):
            for j, line in enumerate(glyphs[ch]):
                for i in range(5):
                    if line & (16 >> i):
                        cells[round(x+(i-2)*5.2), round(y+(j-3)*5.4)] = (255, 255, 255)
        for x in live.TAGS:
            cells[x, 1162] = (0, 235, 0)

        def sample(x, y):
            return cells.get((x, y), (0, 0, 0))

        self.assertEqual(live.label(sample, 0), 'S046')
        with self.assertRaises(ValueError):
            live.label(sample, 2)
        with patch.dict(cells, {live.CENTERS[0]: (180, 180, 180)}), self.assertRaises(ValueError):
            live.label(sample, 0)
        for result in (0, 0xffffffff):
            head = struct.pack('<IIH', 0xd1abffff, result, 0xff2e)
            words = [0xd1abffff, result, (0xff2e << 16) | binascii.crc_hqx(head, 65535)]
            for byte, (a, b, y) in zip(struct.pack('<III', *words), live.BYTES, strict=True):
                for i in range(8):
                    cells[round(a+(b-a)*i/7), y] = (0, 210, 240) if byte & (1 << i) else (245, 160, 30)
            self.assertEqual(live.by_byte(sample, 0), (words, 15))
            a, _, y = live.BYTES[4]
            for wrong in ((240, 170, 30) if result else (0, 225, 245), (90, 150, 90)):
                with patch.dict(cells, {(a, y): wrong}), self.assertRaises(ValueError):
                    live.by_byte(sample, 0)

    def test_controls(self):
        self.assertEqual(CANDIDATE['manifest_sha256'], field.MANIFEST)
        self.assertEqual(CANDIDATE['previous_receipt_sha256'], previous.RECEIPT)
        self.assertEqual(CANDIDATE['observed_predecessor_sha256'], evidence('method-fix-live'))
        self.assertEqual(CANDIDATE['tcg_sha256'], evidence('return-tcg'))
        self.assertEqual(CANDIDATE['early_vm']['filtered_pcs'], list(map(hex, pins.PCS)))
        self.assertEqual(CANDIDATE['early_vm']['fileset_sha256'], pins.IMAGE)
        self.assertNotEqual(SIM['fileset_sha256'], pins.IMAGE)
        self.assertEqual(CANDIDATE['code_blocks'], len(pins.CHECKS))
        rows = CANDIDATE['control']['cases']
        self.assertEqual(tuple(rows), control.CASES)
        lines = []
        for i, case in enumerate(control.CASES):
            rec = rows[case]
            self.assertEqual(rec is not None, i < 4)
            words = rec['words'] if rec else [0]*3
            pixels = rec['bank_fnv32'] if rec else checksum([], 0)
            lines.append(''.join(f'{n:08x}' for n in [i, int(bool(rec)), *words, pixels]))
        self.assertEqual(control.verify(('\n'.join(lines)+'\n').encode()), rows)
        self.assertEqual(rows['zero']['result_u32'], 0)
        self.assertEqual(rows['keep-first']['result_u32'], 1)
        self.assertIsNone(rows['absent'])
        with self.assertRaises(ValueError):
            control.verify(('\n'.join(lines[:-1]+[lines[0]])+'\n').encode())

    def test_records(self):
        guests = SIM['guests']
        self.assertEqual(hashlib.sha256((json.dumps(guests, indent=2, sort_keys=True)+'\n').encode()).hexdigest(),
                         field.bundle.SIM_PIN)
        self.assertEqual(guests['omitted']['packets'], [])
        self.assertEqual(guests['omitted']['formatted'], method.MESSAGE.decode())
        history = guests['appended']['packets']
        self.assertEqual([r['step'] for r in history], list(record.STEPS))
        self.assertEqual([r['phase'] for r in history], [11, 15, 15, 15])
        for rec in history:
            words = rec['words']
            self.assertEqual(checksum(words, rec['phase']), rec['bank_fnv32'])
            self.assertEqual(record.packet(*words), {k: v for k, v in rec.items() if k not in ('words', 'bank_fnv32')})
            for n in range(96):
                bad = words.copy()
                bad[n//32] ^= 1 << (n % 32)
                with self.subTest(step=rec['step'], bit=n), self.assertRaises(ValueError):
                    record.packet(*bad)
        for first, head in ((0xd1ab0100, 0xff2e), (0xd1a30001, 0xff2e), (0xd1ab0001, 0xff6f),
                            (0xd1ab0001, 0xf92e), (0xd1ab0001, 0xff2f), (0xa1ab0001, 0xff2e)):
            crc = binascii.crc_hqx(struct.pack('<IIH', first, 0, head), 65535)
            with self.assertRaises(ValueError):
                record.packet(first, 0, (head << 16) | crc)

    def test_photo(self):
        words = SIM['guests']['appended']['packets'][-1]['words']
        colors = {138: (32, 224, 64), 2778: (208, 64, 255)}
        for n in range(96):
            colors[138+24*(1+n+n//8+n//32)] = (0, 224, 255) if words[n//32] >> (n % 32) & 1 else (255, 176, 32)
        colors.update({2808+20*i: colors[138] for i in range(4)})
        anchors = [(138, 16), (1482, 16), (2778, 16)]

        def sample(x, y):
            center = min(colors, key=lambda u: abs(u-x))
            return colors[center] if abs(center-x) < 8 and abs(y-16) < 12 else (0, 0, 0)

        self.assertTrue(record.decode(sample, anchors, 'S046')['label_matches'])
        self.assertFalse(record.decode(sample, anchors, 'S054')['label_matches'])
        for key, bad in ((2868, (176, 64, 64)), (162, (0, 0, 0)), (2778, (64, 64, 64))):
            with patch.dict(colors, {key: bad}), self.assertRaises(ValueError):
                record.decode(sample, anchors, 'S046')

    def test_before_device_discovery(self):
        for mod, switch in ((fix, usb.METHOD_FIX), (field, usb.RETURN_CODE)):
            with patch.object(mod, 'inputs', return_value=(None, None, {}, {})), \
                    patch.object(usb, 'find_target', side_effect=AssertionError('device discovery')), self.assertRaises(ValueError):
                usb.deploy(None, None, {}, {'wrong': 1}, switch)

    def test_local_stage(self):
        for switch, package in ((usb.METHOD_FIX, fix.bundle), (usb.RETURN_CODE, field.bundle)):
            with tempfile.TemporaryDirectory() as tmp, patch.object(usb, 'disk', side_effect=AssertionError('device access')):
                root = Path(tmp).resolve()/'volume'
                local = root.parent/'local'

                def fixtures(d, names):
                    for key in names:
                        p = d/key
                        p.parent.mkdir(exist_ok=True, parents=True)
                        p.write_bytes((d.name+key).encode())
                    return {key: sha(d/key) for key in names}

                old = fixtures(root, [usb.ACTIVE]+[f'{package.PAYLOAD}file-{i}' for i in range(switch.prior_count-1)])
                new = fixtures(local, package.FILES)
                dev = root.stat().st_dev
                final = usb.stage(root, dev, local, old, new, (root/usb.ACTIVE).read_bytes(), switch)
                self.assertEqual(len(final), switch.prior_count+5)
                self.assertEqual(final, old | new | {switch.backup: old[usb.ACTIVE]})
                self.assertFalse((root/switch.pending).exists())
                with self.assertRaises(ValueError):
                    usb.preflight(root, dev, old, new, switch)
                if switch == usb.METHOD_FIX:
                    receipt = {'before_sha256': old, 'read_only_remount_sha256': final, 'ejected': True,
                               'hardware_execution': False, 'internal_media_modified': False,
                               'volume_uuid': usb.UUID, 'whole_bytes': usb.SIZE}
                    self.assertEqual(previous.check_receipt(receipt, old, new), final)
                    for reason in ({'ejected': False}, {'volume_uuid': ''}, {'internal_media_modified': True},
                                   {'read_only_remount_sha256': final | {switch.backup: 'changed'}}):
                        with self.assertRaises(ValueError):
                            previous.check_receipt(receipt | reason, old, new)
