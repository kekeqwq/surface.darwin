"""Synthetic pixels only. Distinguish request provenance, trap identity and unprotected text."""
import binascii
import json
import struct
import sys
import unittest
from itertools import pairwise
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import denali_reason_live as reason
import denali_request_live as live
import denali_request_photo as request

BLACK = (0, 0, 0)
WHITE = (255, 255, 255)
GREEN = (32, 224, 64)
PURPLE = (208, 64, 255)
RED = (176, 64, 64)
BIT = [(255, 176, 32), (0, 224, 255)]
UPPER = (0xb25a08d4, 0xc04e8489, 0xe33faa07)
LOWER = (0xa49715e0, 0xe7ffdeff, 0xdfe44ddf)
OTHER = (0xa49715f4, 0xe7ffdeff, 0xdfe4747c)
A = [(138, 16), (1482, 16), (2778, 16)]
B = [(138, 48), (1482, 48), (2778, 48)]
VISIBLE = 'L:PANIC: NON-SENSICAL CRYPTO HASH METHOD:'


def slot(n):
    return 138+24*(1+n+n//8+n//32)


def cells(words, phase):
    yield 138, GREEN
    for n in range(96):
        yield slot(n), BIT[words[n//32] >> (n % 32) & 1]
    yield 2778, PURPLE
    for n in range(4):
        yield 2808+20*n, GREEN if phase & (1 << n) else RED


def banks(top=UPPER, bottom=LOWER, tags=(3, 3)):
    stripes = {}
    for center, words, phase in zip((16, 48), (top, bottom), tags, strict=True):
        for x, rgb in cells(words, phase):
            for dx in range(-7, 8):
                stripes[center, x+dx] = rgb

    def pixel(x, y):
        mid = 16 if y < 32 else 48
        return stripes.get((mid, x), BLACK) if abs(y-mid) < 9 else BLACK
    return pixel


def packet(first, word, header):
    crc = binascii.crc_hqx(struct.pack('<IIH', first, word, header), 0xffff)
    return first, word, (header << 16) | crc


def altered(sample, x, y, replacement, radius=0):
    def pixel(u, v):
        return replacement if abs(x-u) <= radius and abs(y-v) <= radius else sample(u, v)
    return pixel


class RequestPhoto(unittest.TestCase):
    def test_crc_banks_and_provenance(self):
        result = request.decode(banks(), A, B)
        self.assertEqual(result['upper'], list(UPPER))
        self.assertEqual(result['lower'], list(LOWER))
        self.assertEqual(result['request']['origin_offset'], 0x25a08d4)
        self.assertEqual(result['fault']['kc_offset'], 0x49715e0)
        self.assertTrue(result['request']['primary_caller'])
        cases = json.loads((ROOT/'evidence/denali-debug-request-candidate.json').read_bytes())['controls']['cases']
        for case in ('outside', 'invalid-return'):
            candidate = cases[case]
            op = request.decode(banks(top=candidate['packet']), A, B)['request']
            self.assertEqual(op, candidate['decoded'])
            self.assertFalse(op['primary_caller'])
            self.assertEqual(op['origin_offset'] is None, case == 'invalid-return')
            self.assertEqual(op['text_offset'] is None, case == 'outside')
        for top in (packet(0xbfffffff, UPPER[1], 0xe33f), packet(UPPER[0], UPPER[1], 0xe33b),
                    packet(UPPER[0]+1, UPPER[1], 0xe33f), packet(UPPER[0], 0xc8804000, 0xe33f)):
            with self.assertRaises(ValueError):
                request.decode(banks(top=top), A, B)

    def test_two_crcs_not_a_build_or_phase_selector(self):
        for y, words, anchors, parser in ((16, UPPER, A, request.request.packet), (48, LOWER, B, request.ec0.packet)):
            base = banks()
            for n in range(96):
                rgb = BIT[1-(words[n//32] >> (n % 32) & 1)]
                changed = altered(base, slot(n), y, rgb, 5)
                values, tags = request.row(changed, anchors, 0)
                self.assertEqual(tags, 3)
                with self.subTest(y=y, bit=n), self.assertRaises(ValueError):
                    parser(*values)
                if n in (0, 31, 32, 63, 64, 95):
                    with self.assertRaises(ValueError):
                        request.decode(changed, A, B)
        for wrong in (OTHER, packet(LOWER[0]+4, LOWER[1], 0xdfe4), packet(LOWER[0], 0, 0xdfe4)):
            self.assertIsInstance(request.ec0.packet(*wrong), dict)
            with self.assertRaisesRegex(ValueError, 'other build'):
                request.decode(banks(bottom=wrong), A, B)
        for tags in ((1, 3), (3, 1), (1, 1), (7, 7)):
            with self.assertRaisesRegex(ValueError, 'other build'):
                request.decode(banks(tags=tags), A, B)

    def test_shift_swapped_rows_and_disagreeing_widths(self):
        good = banks()
        for first, second in ((B, A), (A, A), (A[::-1], B), (A, [(x+12, y) for x, y in B]),
                              ([A[0], (196, 16), A[2]], B), (A, [B[0], (1482, 62), B[2]])):
            with self.subTest(anchors=first), self.assertRaises(ValueError):
                request.decode(good, first, second)
        for y in (16, 48):
            for x in (138, slot(17), 2778, 2848):
                with self.assertRaises(ValueError):
                    request.decode(altered(good, x, y, (100, 100, 100), 5), A, B)
            opposite = BIT[1] if good(slot(0), y) == BIT[0] else BIT[0]
            with self.assertRaisesRegex(ValueError, 'sample widths'):
                request.decode(altered(good, slot(0), y, opposite), A, B)
        for size in (-1, True, 6):
            with self.assertRaises(ValueError):
                request.row(good, A, size)

    def test_independent_nine_point_read(self):
        for words, y0 in ((UPPER, 1318), (LOWER, 1361)):
            samples = {}
            for i, value in enumerate(struct.pack('<III', *words)):
                a, b = live.STARTS[i], live.ENDS[i]
                for n in range(8):
                    x = round(a+(b-a)*n/7)
                    y = round(y0-(x-282)*.024)
                    for dx in range(-4, 5):
                        for dy in range(-5, 6):
                            samples[x+dx, y+dy] = BIT[(value >> n) & 1]
            def sample(x, y, samples=samples):
                return samples.get((x, y), BLACK)
            self.assertEqual(live.crosscheck(sample, y0), list(words))
            x = live.STARTS[0]
            y = round(y0-(x-282)*.024)
            for rgb in (BLACK, BIT[1-(words[0] & 1)]):
                with self.assertRaises(ValueError):
                    live.crosscheck(altered(sample, x-4, y+5, rgb), y0)


def wide():
    # Paint a piecewise-linear lower bank. The decoder must also agree under its separate projective model.
    pixels = {(3822, 1350): PURPLE}
    for x, rgb in zip((3860, 3888, 3914, 3941), (GREEN, GREEN, RED, RED), strict=True):
        pixels[x, 1333] = rgb
    for x, rgb in cells(OTHER, 3):
        for (a, u, v), (b, p, q) in pairwise(reason.BANK):
            if a <= x <= b:
                cx = round(u+(p-u)*(x-a)/(b-a))
                cy = round(v+(q-v)*(x-a)/(b-a))
                for dx in range(-12, 13):
                    for dy in range(-11, 12):
                        pixels[cx+dx, cy+dy] = rgb
                break
    return lambda x, y: pixels.get((x, y), BLACK)


def close(text=VISIBLE):
    font = {v: k for k, v in reason.font().items()}
    pixels = {}
    for (a, left), (b, right) in pairwise(reason.GLYPHS):
        for i in range(a, b+1):
            cx = left+(right-left)*(i-a)/(b-a)
            cy = 1231-.0085*(cx-664)
            for line, bits in enumerate(font[text[i]]):
                for col in range(5):
                    if bits & (16 >> col):
                        x = round(cx+(col-2)*(9.73+.046*i))
                        y = round(cy+(line-3)*(10.8+.028*i))
                        for dx in range(-2, 3):
                            for dy in range(-2, 3):
                                pixels[x+dx, y+dy] = GREEN if i < 2 else WHITE
    return lambda x, y: pixels.get((x, y), BLACK)


class ReasonPhoto(unittest.TestCase):
    def test_literal_glyphs_not_words_selected_by_crc(self):
        field = wide()
        for text in (VISIBLE, VISIBLE.replace('HASH', 'HUSH')):
            decoded = reason.decode(field, close(text))
            self.assertEqual(decoded['visible'], text)
            self.assertIs(decoded['text_crc'], False)
            self.assertIs(decoded['truncation_marker'], False)
            self.assertEqual(decoded['words'], list(OTHER))
        with self.assertRaisesRegex(ValueError, 'different source'):
            reason.decode(field, close('E'+VISIBLE[1:]))

    def test_ambiguous_or_missing_strokes_and_end_marker(self):
        photo, field = close(), wide()
        table = reason.font()
        self.assertEqual(table[(16, 16, 16, 16, 16, 16, 31)], 'L')
        self.assertEqual(table[(0, 0, 4, 0, 0, 4, 0)], ':')
        self.assertEqual(table[(0, 0, 0, 31, 0, 0, 0)], '-')
        with self.assertRaisesRegex(ValueError, 'unrecognized glyph 0'):
            reason.glyphs(altered(photo, 645, 1199, BLACK, 2), table, 2)
        with self.assertRaises(ValueError):
            reason.decode(field, lambda x, y: photo(x+6, y))
        for x, y, rgb in ((3822, 1350, BLACK), (3822, 1319, PURPLE), (3860, 1333, RED), (3941, 1333, GREEN),
                          (417, 1429, BLACK), (3821, 1374, BLACK), (3942, 1371, GREEN)):
            with self.subTest(x=x, y=y), self.assertRaises(ValueError):
                reason.decode(altered(field, x, y, rgb, 5), photo)
