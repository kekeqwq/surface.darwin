"""Check an oblique original-sized Denali D2 photograph with unknown progress, using only a local BMP."""
import argparse
import hashlib
import json
import struct
from dataclasses import asdict
from functools import lru_cache
from pathlib import Path
from statistics import median

import denali_frame_photo as frame
from r0 import require


def fit(sample, band, shift):
    """Use the fixed S, band geometry and brightness. Never take a target step, word or CRC."""
    a, c = band.octets[0][0], band.octets[1][1]
    scale = (c[0]-a[0]) / 384
    pitch = 4*scale
    require(4.85 <= pitch <= 9, 'need legible original size')
    slope = (c[1]-a[1])/(c[0]-a[0])
    skew = shift / (32*scale)
    require(abs(slope) <= .10 and abs(skew) < .2, 'excessive tilt')
    cx, cy = a[0]-152*scale, a[1]-152*scale*slope
    table = frame.photo.font()
    prefix = next(k for k, v in table.items() if v == 'S')
    bits = tuple((r >> i) & 1 for r in prefix for i in reversed(range(5)))

    @lru_cache(maxsize=24000)
    def span(u, v):
        levels = [median(map(min, frame.photo.window(sample, u, v, r))) for r in (0, 1, 2)]
        return min(levels), max(levels)

    def measure(x, y, dx, dy):
        points, spans, dark, light = [], [], 0, 255
        for n in range(4):
            for j in range(-3, 4):
                for i in range(-2, 3):
                    off = (i+6*n)*dx
                    u, v = round(x+off+dy*j*skew), round(y+dy*j+off*slope)
                    if u < 2 or v < 2:
                        return
                    low, high = span(u, v)
                    if n == 0:
                        if bits[len(spans)]:
                            light = min(light, low)
                        else:
                            dark = max(dark, high)
                        if light-dark < 16 or dark > 198 or light < 184:
                            return
                    points.append((u, v))
                    spans.append((low, high))
        # One and only one global split, at the same 140 positions for all three patch widths.
        gaps, left = [], 0
        for right, end in sorted(spans):
            if right-left >= 16 and left <= 198 and right >= 184 and max(172, left+1, dark+1) <= min(210, right, light):
                gaps.append((left, right))
            left = max(left, end)
        if len(gaps) != 1:
            return
        lo, hi = gaps[0]
        rows = tuple(sum(int(spans[m+k][0] >= hi) << (4-k) for k in range(5)) for m in range(0, 140, 5))
        return tuple(points), rows, (hi-lo, lo, hi, x, y, dx, dy)

    grids, parms = {}, {}
    for x2 in range(round(2*cx)-14, round(2*cx)+15):
        for y2 in range(round(2*cy)-6, round(2*cy)+7):
            for mul in (.98, .99, 1, 1.01, 1.02):
                for h in (.95, .975, 1, 1.025, 1.05, 1.075):
                    candidate = measure(x2*.5, y2*.5, pitch*mul, pitch*h)
                    if candidate:
                        points, rows, params = candidate
                        grids[points], parms[points] = rows, params
    bitmap, label, count = frame.whole_label(grids, table)
    best = sorted((v for k, v in parms.items() if grids[k] == bitmap), reverse=True)
    _, lo, hi, x, y, dx, dy = best[0]
    require(count >= 3, 'single or unstable grid')
    return {'label': label, 'same_complete_grid': count, 'candidate_grids': len(grids), 'radii': (0, 1, 2),
            'first_center': (x, y), 'pitch': (dx, dy), 'slope': slope, 'shear': skew, 'brightness': (lo, hi)}


def read(sample, width, height):
    band = frame.wire.locate(sample, width, height)
    grid = frame.lower_grid(sample, band)
    status = fit(sample, band, grid.shift)
    tiles = frame.lower(sample, grid)
    packet = frame.wire.read(sample, band)
    frame.crosscheck(packet, status, tiles)
    return {'scope': 'Image pixels only. The title and the release require a separate check.',
            'shape': [width, height], 'glyphs': status, 'observation': packet, 'lower': tiles,
            'upper_grid': asdict(band), 'lower_grid': asdict(grid),
            'tag_rgb': [list(sample(*p)) for p in band.tags]}


def inspect(raw):
    sample = frame.wire.bmp(raw)
    width, height = struct.unpack_from('<ii', raw, 18)
    return read(sample, width, abs(height)) | {'bitmap_sha256': hashlib.sha256(raw).hexdigest()}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('bmp', type=Path)
    path = parser.parse_args().bmp
    require(path.is_file() and not path.is_symlink() and 54 <= path.stat().st_size <= 144 << 20,
            'supply one original-size local BMP')
    print(json.dumps(inspect(path.read_bytes()), indent=2))
