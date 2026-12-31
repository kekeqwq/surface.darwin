"""Read D2 interval pixels at measured positions. No file discovery, bit repair or hardware claims."""
import struct
from dataclasses import dataclass
from itertools import pairwise
from statistics import median

import denali_interval as interval
from denali_method_live import font
from denali_return_live import window
from r0 import require

# This is execution order, not numeric order. The old S049 tile survives at x=576.
ORDER = (46, 47, 48, *interval.STEPS, 49)
Point = tuple[int, int]


@dataclass(frozen=True)
class Measurement:
    """All coordinates are original photo pixels, not positions from a previous capture."""
    glyphs: tuple[Point, ...]  # center of each 5x7 glyph
    pitch: tuple[float, float]
    anchors: tuple[Point, ...]  # slots 0, 56, 110
    octets: tuple[tuple[Point, Point], ...]  # measured first and last bit of each byte
    tags: tuple[Point, ...]
    milestones: tuple[Point, ...]  # S042..S049
    progress: tuple[Point, ...]  # green patch centers for S126..135
    returns: tuple[Point, ...]  # eight security extension slots, not success counts

    def check(self):
        require(len(self.octets) == 12 and all(len(pair) == 2 for pair in self.octets), 'missing byte endpoints')
        endpoints = tuple(p for pair in self.octets for p in pair)
        for points, size in ((self.glyphs, 4), (self.anchors, 3), (endpoints, 24), (self.tags, 4),
                             (self.milestones, 8), (self.progress, 10), (self.returns, 8)):
            require(len(points) == size and all(len(p) == 2 and all(type(v) is int and 0 <= v < 16384 for v in p)
                    for p in points) and all(a[0] < b[0] for a, b in pairwise(points)), 'wrong or reversed centers')
        left, _, right = self.anchors
        require(self.glyphs[-1][0] < left[0] < endpoints[0][0] < endpoints[-1][0] < right[0] < self.tags[0][0] and
                self.milestones[-1][0] < self.progress[0][0] < self.progress[-1][0] < self.returns[0][0] and
                len(self.pitch) == 2 and all(type(v) in (float, int) and 3 <= v <= 24 for v in self.pitch),
                'overlapping banks or invalid glyph pitch')
        for i, (start, end) in enumerate(self.octets):
            require(end[0]-start[0] >= 7*12, f'undersampled byte {i}')
        require(all(b[0]-a[0] >= 8 for a, b in pairwise(self.progress)), 'undersampled progress tiles')


def status(sample, geometry, radius):
    require(type(radius) is int and radius in (0, 1, 2), 'wrong glyph radius')
    table = font()
    dx, dy = geometry.pitch
    label = ''
    for x, y in geometry.glyphs:
        bitmap = []
        for j in range(-3, 4):
            line = 0
            for i in range(-2, 3):
                pixels = window(sample, round(x+i*dx), round(y+j*dy), radius)
                level = median(map(min, pixels))
                require(level <= 170 or level >= 195, 'uncertain glyph stroke')
                line = (line << 1) | int(level >= 195)
            bitmap.append(line)
        require(tuple(bitmap) in table, 'unrecognized glyph')
        label += table[tuple(bitmap)]
    require(label[0] == 'S' and label[1:].isdigit(), 'not an upper status label')
    return label


def by_byte(sample, geometry, radius):
    """Independent of row() projection: piecewise centers, per-pixel deltas and bitwise CRC."""
    require(type(radius) is int and 0 <= radius <= 5, 'invalid byte radius')
    data = bytearray()
    for (x, y), (u, v) in geometry.octets:
        byte = 0
        for i in range(8):
            area = window(sample, round(x+(u-x)*i/7), round(y+(v-y)*i/7), radius)
            delta = median(b-r for r, _, b in area)
            require(abs(delta) > 110 and median(g for _, g, _ in area) > 100, 'ambiguous bit')
            byte |= int(delta > 0) << i
        data.append(byte)
    crc = 0xffff
    for value in data[:8]+data[10:]:
        crc ^= value << 8
        for _ in range(8):
            crc = ((crc << 1) ^ (0x1021 if crc & 0x8000 else 0)) & 65535
    require(crc == int.from_bytes(data[8:10], 'little'), 'bytewise CRC mismatch')
    flags = 0
    for i, point in enumerate(geometry.tags):
        r, g, b = (median(ch) for ch in zip(*window(sample, *point, radius), strict=True))
        require(abs(g-r) > 80 and max(r, g)-b > 70, 'ambiguous tag')
        flags |= int(g > r) << i
    return list(struct.unpack('<III', data)), flags


def lower(sample, geometry):
    """Read lower patches independently, before consulting the upper packet or expected order."""
    def patch(point, kind):
        # A narrow step has 12 colored pixels before perspective. Never average over the black gap.
        pixels = window(sample, *point, 2 if kind == 'green' else 4)
        if all(max(rgb) < 105 for rgb in pixels):
            return 'dark'
        if kind == 'green':
            good = all(g > 130 and g-max(r, b) > 65 for r, g, b in pixels)
        elif kind == 'white':
            good = all(min(rgb) > 180 for rgb in pixels)
        else:
            good = all(min(g, b)-r > 110 and min(g, b) > 140 for r, g, b in pixels)
        require(good, 'uncertain '+kind+' patch')
        return kind

    return {'lower_42_to_49': [patch(p, 'white') for p in geometry.milestones],
            'lower_126_to_135': [patch(p, 'green') for p in geometry.progress],
            'return_tiles': [patch(p, 'cyan') for p in geometry.returns]}


def decode(sample, geometry):
    """Strict complete-frame reading only. A rejected frame is not evidence of a particular fault."""
    geometry.check()
    labels = [status(sample, geometry, r) for r in (0, 1)]
    require(labels[0] == labels[1], 'glyph widths disagree')
    tiles = lower(sample, geometry)
    packet = interval.decode(sample, geometry.anchors, labels[0])
    require(packet['kind'] in ('counts', 'interval') and packet['label_matches'], 'stale label or earlier packet')
    for radius in (0, 2, 5):
        require(by_byte(sample, geometry, radius) == (packet['words'], packet['phase']), 'independent readings disagree')
    done = ORDER[:ORDER.index(packet['step'])+1]
    require(tiles['lower_42_to_49'] == ['white' if n < 46 or n in done else 'dark' for n in range(42, 50)] and
            tiles['lower_126_to_135'] == ['green' if n in done else 'dark' for n in interval.STEPS],
            'partial, stale or inconsistent progress')
    # A late record cannot prove which EFI title was selected. In particular S048 can match an older build.
    return packet | tiles | {'label': labels[0], 'crc16': packet['words'][2] & 65535,
                             'tag_rgb': [list(sample(*p)) for p in geometry.tags]}
