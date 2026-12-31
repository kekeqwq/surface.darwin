"""Generated samples only, using the field renderer coordinates at two distinct scales."""
import binascii
import struct
import sys
import unittest
from dataclasses import replace
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import denali_interval_photo as photo
from denali_method_live import font

BLACK = (10, 12, 14)
WHITE = (255, 255, 255)
GREEN = (32, 224, 64)
CYAN = (0, 224, 255)
ORANGE = (255, 176, 32)
PURPLE = (208, 64, 255)


def capture(step, *, scale=1, status=None, first=0xd2bb0201, result=0, phase=15, override=None):
    """Build the display from a simulated stage, not from the decoder's ORDER or its predictions."""
    def point(x, y=16):
        return 31+scale*x, 41+scale*y

    def cell(n):
        return 138+24*(1+n+n//8+n//32)

    g = photo.Measurement(tuple(point(10+i*24) for i in range(4)), (4*scale, 4*scale),
                          (point(138), point(1482), point(2778)),
                          tuple((point(cell(i)), point(cell(i+7))) for i in range(0, 96, 8)),
                          tuple(point(2808+i*20) for i in range(4)), tuple(point(144+i*64, 48) for i in range(8)),
                          tuple(point(646+i*16, 48) for i in range(10)), tuple(point(2064+i*64, 48) for i in range(8)))
    header = 0xf000 | phase << 8 | step
    crc = binascii.crc_hqx(struct.pack('<IIH', first, result, header), 65535)
    words = override or [first, result, header << 16 | crc]
    glyphs = {ch: glyph for glyph, ch in font().items()}
    glyph = [glyphs[c] for c in status or f'S{step:03d}']
    bits = {cell(n): CYAN if words[n//32] & 1 << (n % 32) else ORANGE for n in range(96)}
    bits.update({138: GREEN, 2778: PURPLE})
    colors = [GREEN if phase & (1 << i) else (176, 64, 64) for i in range(4)]

    def sample(u, v):
        x, y = (u-31)//scale, (v-41)//scale
        if 32 <= y < 64:
            if 128 <= x < 640 and x % 64 < 32:
                mark = 42+(x-128)//64
                if (mark <= 48 and mark <= step) or (mark == step == 49):
                    return WHITE
            if 640 <= x < 800 and x % 16 < 12 and (step == 49 or x//16-40+126 <= step):
                return GREEN
            return CYAN if 2048 <= x < 2560 and x % 64 < 32 else BLACK
        if 0 <= x < 96 and 2 <= y < 30 and x % 24 < 20:
            return WHITE if glyph[x//24][(y-2)//4] & (16 >> (x % 24//4)) else BLACK
        if 4 <= y < 28:
            if 2800 <= x < 2880 and x % 20 < 16:
                return colors[(x-2800)//20]
            if 128 <= x < 2792 and (x-128) % 24 < 20:
                return bits.get(138+24*((x-128)//24), BLACK)
        return BLACK

    return sample, g, words


class Photo(unittest.TestCase):
    def test_chronology(self):
        for step in (46, 47, 48, *range(126, 136), 49):
            with self.subTest(step=step):
                sample, g, words = capture(step, scale=1+step % 2)
                packet = photo.decode(sample, g)
                self.assertEqual(packet['words'], words)
                self.assertEqual(packet['step'], step)
                self.assertEqual(packet['lower_42_to_49'][-1], 'white' if step == 49 else 'dark')
                self.assertEqual(packet['lower_126_to_135'].count('green'), 10 if step == 49 else max(0, step-125))
                self.assertEqual(packet['return_tiles'], ['cyan']*8)
                self.assertEqual(packet['tag_rgb'], [list(GREEN)]*4)
                self.assertEqual(packet['kind'], 'interval' if step >= 126 else 'counts')

    def test_no_expected_result_or_counter_injection(self):
        sample, g, _ = capture(134, first=0xd289ffff, result=0xdc008017, phase=9)
        packet = photo.decode(sample, g)
        self.assertIsNone(packet['static'])
        self.assertIsNone(packet['engineering'])
        self.assertFalse(packet['init'] or packet['loaded'])
        self.assertEqual((packet['result_u32'], packet['phase_on_return'], packet['phase']), (0xdc008017, 9, 9))
        self.assertEqual(packet['lower_126_to_135'], ['green']*9+['dark'])

    def test_inconsistent_frame(self):
        sample, g, words = capture(131)
        for xy, color in ((g.milestones[7], WHITE), (g.milestones[6], BLACK), (g.progress[0], BLACK),
                          (g.progress[6], GREEN), (g.progress[5], CYAN), (g.tags[2], (176, 64, 64)),
                          (g.anchors[2], BLACK), (g.glyphs[3], (180, 180, 180)), (g.returns[0], GREEN)):
            with self.subTest(xy=xy), self.assertRaises(ValueError):
                photo.decode(lambda x, y, xy=xy, color=color: color if (x, y) == xy else sample(x, y), g)
        for label in ('S050', 'S049', 'S132', 'E020'):
            with self.subTest(label=label), self.assertRaises(ValueError):
                photo.decode(capture(131, status=label)[0], g)
        for step, other in ((49, 135), (135, 49), (126, 48), (128, 129)):
            upper, g, _ = capture(step)
            lower, _, _ = capture(other)
            with self.subTest(step=step), self.assertRaisesRegex(ValueError, 'inconsistent progress'):
                photo.decode(lambda x, y, upper=upper, lower=lower: (upper if y < 73 else lower)(x, y), g)
        for n in range(96):
            bad = words.copy()
            bad[n//32] ^= 1 << (n % 32)
            with self.subTest(bit=n), self.assertRaisesRegex(ValueError, 'CRC mismatch'):
                photo.by_byte(capture(131, override=bad)[0], g, 0)

    def test_no_geometry_repair(self):
        sample, g, _ = capture(130)
        for change in ({'octets': g.octets[:-1]}, {'glyphs': g.glyphs[::-1]}, {'progress': g.progress[::-1]},
                       {'pitch': (4, False)}, {'milestones': g.milestones[1:]}, {'returns': g.returns[1:]},
                       {'anchors': (g.anchors[0], g.anchors[0], g.anchors[-1])}, {'tags': g.tags[::-1]}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                photo.decode(sample, replace(g, **change))
        # First projection still correct, separately measured endpoint wrong by half a cell.
        (x, y), end = g.octets[0]
        offset = replace(g, octets=(((x+12, y), end), *g.octets[1:]))
        with self.assertRaisesRegex(ValueError, 'ambiguous bit'):
            photo.decode(sample, offset)
