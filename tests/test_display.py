"""Host checks for the independent ramfb transfer and registration proof."""
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import adt
import c2
import display


class Display(unittest.TestCase):
    def test_lifecycle(self):
        rows = [(1, 0, 10, 0), (2, 1, 1, 0), (3, 0, 1, 1), (4, 1, 1, 1),
                (5, 1, 0, 0), (6, 800, 600, 1920000), (7, 1, 0, 1), (8, 1, 4, 0)]
        self.assertTrue(display.validate_events('register', rows)['registered'])
        for case in ('headless', 'allocate', 'present'):
            with self.assertRaises(ValueError):
                display.validate_events(case, rows)
        for index in range(8):
            changed = rows.copy()
            changed[index] = (*changed[index][:3], changed[index][3]^1)
            with self.assertRaises(ValueError):
                display.validate_events('register', changed)

    def test_present_only(self):
        rows = [(1, 0, 8, 0), (2, 1, 1, 1), (3, 0, 1, 0), (4, 0, 0, 0), (5, 0, 1, 1),
                (6, 0, 0, 0), (7, 1, 1, 0), (8, 1, 3, 0), (9, 1, 0, 0), (10, 0, 1, 1920000), (11, 0, 1, 1920000)]
        self.assertFalse(display.validate_events('present', rows)['registered'])
        for bad in (rows[:-1], rows+[rows[-1]], rows[:-3]+[(9, 0, 1, 1), *rows[-2:]]):
            with self.assertRaises(ValueError):
                display.validate_events('present', bad)
        for mode in ({'md': 'hfs'}, {'store_case': 'create'}, {'root_bundle': b'x'}, {'virt_ro': True}):
            with self.assertRaises(ValueError):
                c2.stage(None, None, True, gop_phase=3, **mode)
        for phase in (0, True, 2, 5, '4'):
            with self.assertRaises(ValueError):
                c2.stage(None, None, True, gop_phase=phase)

    def test_pixels(self):
        rgb = bytearray(b'P6\n800 600\n255\n')
        for y in range(600):
            for x in range(800):
                rgb.extend(((x+y*3)&255, (x*5+y)&255, (x^y)&255))
        self.assertEqual(display.pixels(rgb), 'efbd24a00912ae9b4f8b53e11670574aac7abc1d425a7b243c22dac66581dd5c')
        for byte in (0, 15, len(rgb)-1):
            rgb[byte] ^= 1
            with self.assertRaises(ValueError):
                display.pixels(rgb)
            rgb[byte] ^= 1

    def test_adt_normalization_only_masks_entropy(self):
        def prop(k, v):
            return struct.pack('<32sI', k, len(v))+v
        head = (struct.pack('<II', 1, 1)+prop(b'name', bytes(4)) + struct.pack('<II', 3, 0) +
                prop(b'name', b'chosen\0\0')+prop(b'phase', bytes(4)))
        first = head+prop(b'random-seed', bytes(range(256)))
        second = head+prop(b'random-seed', bytes(reversed(range(256))))
        self.assertEqual(adt.normalized_adt(first), adt.normalized_adt(second))
        other = head[:-1]+b'\1'+first[len(head):]
        self.assertNotEqual(adt.normalized_adt(first), adt.normalized_adt(other))
        with self.assertRaises(ValueError):
            adt.normalized_adt(head+prop(b'random-seed', bytes(256)))
