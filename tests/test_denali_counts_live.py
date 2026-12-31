"""No private images: exercise measured geometry using generated strokes, tiles and packets."""
import binascii
import hashlib
import json
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import denali_counts as counts
import denali_counts_live as live
from denali_method_live import font
from r0 import sha


def document(name):
    return ROOT/'evidence'/f'denali-{name}.json'


def frame(words, status='S048', flags=15, last=48):
    """Render a coarse synthetic photo in the independently measured byte coordinate system."""
    ink = {ch: glyph for glyph, ch in font().items()}
    positions = {278: (20, 235, 42), 3641: (238, 10, 247)}
    for value, (x, end, _) in zip(struct.pack('<III', *words), live.BYTES, strict=True):
        for i in range(8):
            positions[round(x+(end-x)*i/7)] = (0, 206, 244) if value & (1 << i) else (255, 185, 20)
    for i, x in enumerate(live.TAGS):
        positions[x] = (10, 237, 17) if flags & (1 << i) else (210, 42, 38)
    black, white = (20, 21, 22), (231, 228, 239)
    lower = {x: white if step <= last else black for step, x in enumerate(live.EARLY, 42)}
    lower.update(dict.fromkeys(live.CYAN, (0, 244, 252)))

    def sample(x, y):
        if y >= 935:
            key = min(lower, key=lambda u: abs(x-u))
            return lower[key] if abs(key-x) < 17 else black
        if x < 235:
            for ch, (cx, cy) in zip(status, live.CENTERS, strict=True):
                col, line = round((x-cx)/5.1)+2, round((y-cy)/5.2)+3
                if 0 <= col < 5 and 0 <= line < 7 and ink[ch][line] & (16 >> col):
                    return white
            return black
        key = min(positions, key=lambda u: abs(x-u))
        return positions[key] if abs(key-x) <= 13 and 894 < y < 925 else black

    return sample


class Live(unittest.TestCase):
    def test_public_record(self):
        doc = json.loads(document('cache-counts-live').read_bytes())
        record = doc['record']
        staged = json.loads(document('cache-counts-usb').read_bytes())
        self.assertEqual(doc['manual_entry_seen'], staged['manual_entry'])
        self.assertEqual(doc['candidate_sha256'], sha(document('cache-counts-candidate')))
        self.assertEqual(doc['usb_evidence_sha256'], sha(document('cache-counts-usb')))
        self.assertEqual(doc['decoder_sha256'], sha(ROOT/'tools/denali_counts_live.py'))
        self.assertEqual(doc['decode_sha256'], hashlib.sha256((json.dumps(record, indent=2)+'\n').encode()).hexdigest())
        self.assertEqual(record['receipt_sha256'], staged['receipt_sha256'])
        self.assertEqual(record['photos'], live.PHOTOS)
        self.assertNotEqual(record['photos']['source.jpg'], counts.live.PHOTOS['source.jpg'])
        self.assertEqual(record['fileset_sha256'], live.pins.IMAGE)
        self.assertEqual(record['runtime_object_sha256'], counts.live.TRUST_OBJECT)
        self.assertEqual(record['observer_sha256'], live.field.bundle.tcg.OBSERVER)
        self.assertEqual(doc['maps_sha256'], list(live.field.bundle.layout.FIELD_MAPS))
        self.assertEqual(doc['link_lists_sha256'], list(live.LINKS))
        self.assertEqual(record['words'], [0xd2bb0201, 0, 0xff301f01])
        self.assertEqual(counts.packet(*record['words']), {k: record[k] for k in ('step', 'phase_on_return', 'phase',
                         'result_u32', 'init', 'loaded', 'static', 'engineering')})
        self.assertEqual([record[k] for k in ('label', 'step', 'phase_on_return', 'phase', 'result_u32', 'crc16')],
                         ['S048', 48, 11, 15, 0, 0x1f01])
        self.assertTrue(record['label_matches'] and record['init'] and record['loaded'] and doc['surface_executed'])
        self.assertEqual((record['static'], record['engineering'], doc['original_modules_in_staged_input']), (2, 1, 3))
        self.assertEqual((record['lower_42_to_49'], record['cyan_tiles']), (['white']*7+['dark'], 8))
        self.assertEqual(doc['last_visible_step'], 48)
        for key in ('s049_visible', 'system_booted', 'install_ready', 'erase_authorized'):
            self.assertIs(doc[key], False)
        for key in ('machine_lockdown_entered', 'machine_lockdown_returned', 'mbuf_tag_init_entered', 'failure_pc'):
            self.assertIsNone(doc[key])
        interval = record['static_call_sites_and_targets_kc_relative']
        self.assertEqual([interval[i] for i in (0, 1, -2, -1)], [['0x5263db4', '0x49c0a84'],
                         ['0x5263db8', '0x4f6e360'], ['0x5263de4', '0x4b97ef4'], ['0x5263dec', '0x49c0a84']])
        geometry = doc['measurement']
        self.assertEqual(geometry['glyph_centers'], list(map(list, live.CENTERS)))
        self.assertEqual(geometry['projection_anchors'], list(map(list, live.ANCHORS)))
        self.assertEqual(geometry['byte_endpoints'], list(map(list, live.BYTES)))
        self.assertFalse(geometry['crc_search'] or geometry['bit_repair'])

    def test_independent_measurements(self):
        for step, first, result, flags in ((48, 0xd2bb0201, 0, 15), (47, 0xd2990000, 0xf001, 9),
                                           (49, 0xd2bbff03, 0xffffffff, 15)):
            head = 0xf000 | (flags << 8) | step
            check = binascii.crc_hqx(struct.pack('<IIH', first, result, head), 65535)
            words = [first, result, (head << 16) | check]
            sample = frame(words, f'S{step:03d}', flags, step)
            self.assertEqual(live.decode(sample)['words'], words)
            self.assertEqual(live.by_byte(sample, 5), (words, flags))
        self.assertIsNone(live.decode(sample)['static'])

    def test_disagreeing_cells_refused(self):
        words = [0xd2bb0201, 0, 0xff301f01]
        for params in ({'status': 'S049'}, {'flags': 11}, {'last': 49}, {'last': 47}):
            with self.subTest(params=params), self.assertRaises(ValueError):
                live.decode(frame(words, **params))
        sample = frame(words)
        for xy in ((775, 950), (857, 950), (2814, 950), (114, 909), (308, 910), (3703, 914)):
            with self.subTest(xy=xy), self.assertRaises(ValueError):
                live.decode(lambda x, y, xy=xy: (180, 180, 180) if xy == (x, y) else sample(x, y))
        for n in range(96):
            bad = words.copy()
            bad[n//32] ^= 1 << (n % 32)
            with self.subTest(bit=n), self.assertRaisesRegex(ValueError, 'CRC mismatch'):
                live.by_byte(frame(bad), 0)
        with self.assertRaisesRegex(ValueError, 'predecessor'):
            live.decode(frame([0xd1abffff, 0, 0xff2e9250], 'S046', 15, 46))
