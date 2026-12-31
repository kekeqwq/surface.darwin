"""Read a complete Denali D2 screen from a local photograph. No inference of release or hardware provenance."""
import argparse
import hashlib
import json
import os
import struct
import subprocess
import tempfile
from bisect import bisect_right
from collections import Counter
from dataclasses import asdict, dataclass
from functools import lru_cache
from pathlib import Path
from statistics import median

import denali_interval_photo as photo
import denali_wire_photo as wire
from denali_interval_pixels import BITS, GEOMETRY
from denali_prematch import ORDER
from r0 import require
from sources import ROOT


@dataclass(frozen=True)
class Lower:
    milestones: tuple
    progress: tuple
    returns: tuple
    extra: tuple
    shift: float


def lower_grid(sample, band):
    # Use the measured edges of each octet, not a linear fit to the whole display.
    points = [(138, *band.anchors[0]), *((u, *p) for k, pair in enumerate(band.octets)
              for u, p in zip((BITS[8*k], BITS[8*k+7]), pair, strict=True)), (2778, *band.anchors[-1])]
    knots = [p[0] for p in points]

    def project(u):
        i = bisect_right(knots, u)-1
        a, x, y = points[i]
        b, z, w = points[i+1]
        t = (u-a)/(b-a)
        near = max(0, min(10, i//2-1))
        v0, p0, _ = points[1+2*near]
        v1, p1, _ = points[4+2*near]
        scale = (p1-p0)/(v1-v0)
        return x+(z-x)*t, y+(w-y)*t, scale

    # S042..045 are already present before this protocol starts. Measure horizontal
    # shear from these four alone, never from cells used to decide the last step.
    shifts = []
    for pos, _ in GEOMETRY.milestones[:4]:
        px, py, scale = project(pos)
        y = round(py+32*scale)
        left = right = round(px)
        while left > px-26*scale and min(sample(left, y)) > 185:
            left -= 1
        while right < px+26*scale and min(sample(right, y)) > 185:
            right += 1
        require(27 <= (right-left-1)/scale <= 38, 'missing or overwritten lower reference')
        shifts.append((left+right)/2-px)
    shift = median(shifts)
    require(max(shifts)-min(shifts) < 5 and abs(shift) < 9, 'uncertain lower alignment')

    def point(u):
        x, y, scale = project(u)
        return round(x+shift), round(y+32*scale)

    return Lower(*(tuple(point(u) for u, _ in group) for group in
                   (GEOMETRY.milestones, GEOMETRY.progress, GEOMETRY.returns)), (point(614), point(630)), shift)


def lower(sample, grid):
    result = photo.lower(sample, grid)
    extra = []
    for pt in grid.extra:
        pixels = photo.window(sample, *pt, 2)
        if all(g > 130 and g-max(r, b) > 65 for r, g, b in pixels):
            extra.append('green')
        else:
            require(all(max(rgb) < 160 and rgb[1]-max(rgb[0], rgb[2]) < 35 for rgb in pixels),
                    'unclassified pre-match slot')
            extra.append('unlit')
    return result | {'extra_centers': extra}


def whole_label(grids, table):
    # Keep only bitmaps that were observed in full. No bitwise voting or nearest glyph.
    require(grids, 'no stable status grid')
    counts = Counter(grids.values())
    pattern, hits = counts.most_common(1)[0]
    require(3*hits >= 2*len(grids), 'competing complete bitmaps')
    labels = set()
    for candidate in counts:
        text = ''.join(table.get(candidate[j:j+7], '?') for j in range(0, 28, 7))
        if '?' not in text:
            require(text.startswith('S') and text[1:].isdigit(), 'not a status label')
            labels.add(text)
    require(len(labels) == 1 and all(pattern[j:j+7] in table for j in range(0, 28, 7)),
            'unknown or conflicting glyphs')
    return pattern, labels.pop(), hits


def glyphs(sample, band, shift):
    """Fit the fixed S and a uniform brightness split before looking at any packet or digit value."""
    a, c = band.octets[0][0], band.octets[1][1]
    scale = (c[0]-a[0])/(16*24)
    slope = (c[1]-a[1])/(c[0]-a[0])
    cx = a[0]-152*scale
    cy = a[1]+(cx-a[0])*slope
    pitch = 4*scale
    shear = shift/(32*scale)
    require(3.8 <= pitch <= 12 and abs(shear) < .2, 'undersampled or skewed status')
    radii = (0, 1, 2) if pitch >= 4.85 else (0, 1)
    table = photo.font()
    start = next(k for k, v in table.items() if v == 'S')
    bits = [(row >> (4-i)) & 1 for row in start for i in range(5) for _ in radii]

    @lru_cache(maxsize=20000)
    def ink(x, y, r):
        return median(map(min, photo.window(sample, x, y, r)))

    def centers(x, y, dy, n):
        u = round(x+6*n*pitch)
        v = round(y+6*n*pitch*slope)
        for j in range(-3, 4):
            for i in range(-2, 3):
                yield u+round(i*pitch)+round(shear*dy*j), v+round(dy*j)

    def measure(x, y, h):
        prefix = [ink(u, v, r) for u, v in centers(x, y, h, 0) for r in radii]
        dark = max(l for l, k in zip(prefix, bits, strict=True) if not k)
        light = min(l for l, k in zip(prefix, bits, strict=True) if k)
        if dark > 204 or light < 194 or light-dark < 9:
            return
        points = tuple(pt for n in range(4) for pt in centers(x, y, h, n))
        ranges = []
        for u, v in points:
            levels = [ink(u, v, r) for r in radii]
            ranges.append((min(levels), max(levels)))
        # Exactly one admissible gap may separate all 140 cells at every sampling width.
        gaps, left = [], 0
        for right, end in sorted(ranges):
            if (left <= 204 and right >= 194 and right-left >= 9 and
                    max(172, left+1, dark+1) <= min(212, right, light)):
                gaps.append((left, right))
            left = max(end, left)
        if len(gaps) != 1:
            return
        lo, hi = gaps[0]
        rows = tuple(sum(int(ranges[m+j][0] >= hi) << (4-j) for j in range(5)) for m in range(0, 140, 5))
        return points, rows, (hi-lo, lo, hi, x, y, h)

    grids, fits = {}, {}
    for x in range(round(cx)-4, round(cx)+5):
        for y in range(round(cy)-5, round(cy)+6):
            for f in (.94, .98, 1, 1.015, 1.03, 1.045, 1.06):
                h = pitch*f
                if x-2*pitch-abs(shear*h*3) < max(radii)-.4 or y-3*h < max(radii)-.4:
                    continue
                candidate = measure(x, y, h)
                if candidate:
                    pts, bitmap, params = candidate
                    grids[pts] = bitmap
                    fits[pts] = params
    bitmap, label, count = whole_label(grids, table)
    _, lo, hi, x, y, h = max(fits[p] for p, val in grids.items() if val == bitmap)
    return {'label': label, 'same_complete_grid': count, 'candidate_grids': len(grids), 'radii': radii,
            'first_center': (x, y), 'pitch': (pitch, h), 'slope': slope, 'shear': shear, 'brightness': (lo, hi)}


def crosscheck(packet, status, tiles):
    n = packet['step']
    require(n in ORDER and status['label'] == f'S{n:03d}', 'label does not match D2')
    done = ORDER[:ORDER.index(n)+1]
    require(tiles['lower_42_to_49'] == ['white' if i < 46 or i in done else 'dark' for i in range(42, 50)] and
            tiles['lower_126_to_135'] == ['green' if i in done else 'dark' for i in range(126, 136)] and
            tiles['extra_centers'] == ['green' if i in done else 'unlit' for i in (136, 137)] and
            tiles['return_tiles'] == ['cyan']*8, 'lower row disagrees or is incomplete')


def read(sample, width, height):
    band = wire.locate(sample, width, height)
    grid = lower_grid(sample, band)
    tiles = lower(sample, grid)
    status = glyphs(sample, band, grid.shift)
    packet = wire.read(sample, band)
    crosscheck(packet, status, tiles)
    return {'scope': 'Pixels only. The title, release, USB receipt and physical execution require separate evidence.',
            'shape': [width, height], 'glyphs': status, 'observation': packet, 'lower': tiles,
            'upper_grid': asdict(band), 'lower_grid': asdict(grid)}


def inspect(raw):
    sample = wire.bmp(raw)
    width, height = struct.unpack_from('<ii', raw, 18)
    return read(sample, width, abs(height)) | {'bitmap_sha256': hashlib.sha256(raw).hexdigest()}


def source(path):
    suffix = path.suffix.lower()
    require(path.is_file() and not path.is_symlink() and path.stat().st_size <= 144 << 20 and
            suffix in ('.heic', '.jpg', '.jpeg', '.bmp'), 'supply one local original HEIC, JPEG or BMP')
    original = path.read_bytes()
    if suffix == '.bmp':
        raw = original
    else:
        require(len(original) < 32 << 20, 'unexpectedly large camera image')
        with tempfile.TemporaryDirectory(dir=ROOT/'build') as folder:
            copy, bitmap = Path(folder)/('original'+suffix), Path(folder)/'photo.bmp'
            copy.write_bytes(original)
            subprocess.run(['/usr/bin/sips', '-s', 'format', 'bmp', copy, '--out', bitmap],
                           check=True, timeout=30, stdout=subprocess.DEVNULL)
            require(0 < bitmap.stat().st_size <= 144 << 20, 'bitmap too large')
            raw = bitmap.read_bytes()
    return inspect(raw) | {'source_sha256': hashlib.sha256(original).hexdigest()}


if __name__ == '__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('photo', type=Path)
    print(json.dumps(source(parser.parse_args().photo), indent=2))
