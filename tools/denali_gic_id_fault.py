"""Recognize only a red or magenta GIC ID terminal. Never decode partial data, infer a PC or count bus reads."""
import argparse
import json
import os
import struct
import subprocess
import tempfile
from pathlib import Path
from statistics import median

import denali_gic_id as protocol
import denali_wire_photo as wire
from r0 import require
from sources import ROOT


def color(rgb):
    r, g, b = rgb
    if r > 165 and r-max(g, b) > 95 and g < 100:
        return 'red'
    if min(r, b) > 140 and min(r, b)-g > 75:
        return 'magenta'
    if g > 135 and g-max(r, b) > 65:
        return 'green'
    if r > 170 and 90 < g < r-30 and g-b > 70:
        return 'amber'
    if max(rgb) < 135 and max(rgb)-min(rgb) < 55:
        return 'dark'
    if min(rgb) > 180:
        return 'white'
    return None


def regions(sample, width, height):
    step = max(2, width//1100)
    pixels = {}
    for y in range(step//2, height, step):
        for x in range(step//2, width//3, step):
            hit = color(sample(x, y))
            if hit in ('red', 'magenta'):
                pixels[x, y] = hit
                require(len(pixels) < 90000, 'too much colored background')
    candidates = []
    while pixels:
        pt, label = pixels.popitem()
        todo, area = [pt], []
        while todo:
            x, y = todo.pop()
            area.append((x, y))
            for other in ((x-step, y), (x+step, y), (x, y-step), (x, y+step)):
                if pixels.get(other) == label:
                    del pixels[other]
                    todo.append(other)
        if len(area) < 32:
            continue
        xs, ys = zip(*area, strict=True)
        w, h = max(xs)-min(xs)+step, max(ys)-min(ys)+step
        if .014*width < w < .053*width and .19*w < h < .61*w and len(xs)*step**2 > .43*w*h:
            candidates.append((round(median(xs)), round(median(ys)), w, label))
    require(len(candidates) <= 24, 'too many candidates')
    return candidates


def inspect_patch(sample, width, height, cx, cy, size, label):
    # Fit the bar with vertical and sloped horizontal cuts. Do not use
    # the outcome of the top three cells to calibrate any of the points.
    def extent(x, y, dx, dy):
        def here(i):
            a, b = round(x+dx*i), round(y+dy*i)
            return 0 <= a < width and 0 <= b < height and color(sample(a, b)) == label
        if not here(0):
            return
        left = right = 0
        while left > -size and here(left-1):
            left -= 1
        while right < size and here(right+1):
            right += 1
        return (left+right)/2, right-left+1

    offsets = [round(size*k/40) for k in range(-13, 14)]
    vert = [extent(cx+x, cy, 0, 1) for x in offsets]
    if any(not item for item in vert):
        return
    slope = sum(x*v[0] for x, v in zip(offsets, vert, strict=True))/sum(x*x for x in offsets)
    thick = median(v[1] for v in vert)
    if abs(slope) > .16 or any(abs(n-thick) > .14*thick for _, n in vert):
        return
    cy += median(v[0]-x*slope for x, v in zip(offsets, vert, strict=True))
    ys = [round(thick*k/20) for k in range(-7, 8)]
    scans = [extent(cx, cy+y, 1, slope) for y in ys]
    if any(not item for item in scans):
        return
    sx = median(v[1] for v in scans)/88
    shear = sum(y*v[0] for y, v in zip(ys, scans, strict=True))/sum(y*y for y in ys)
    dx = median(v[0]-y*shear for y, v in zip(ys, scans, strict=True))
    cx, cy = cx+dx, cy+dx*slope
    if not (.7 < sx < 4 and abs(shear) < .24 and .75 < thick/(28*sx) < 1.25 and
            all(abs(n-88*sx) <= 5*sx for _, n in scans)):
        return

    def project(x, y):
        rise = (y-45.5)*thick/28
        run = (x-107.5)*sx+rise*shear
        return round(cx+run), round(cy+slope*run+rise)

    def window(pt, r):
        x, y = pt
        if x-r < 0 or x+r >= width or y-r < 0 or y+r >= height:
            return {None}
        return {color(rgb) for rgb in wire.photo.window(sample, *pt, r)}

    # Require all 64 independently projected checkerboard centers and
    # both ends of the bar. A single unrelated magenta patch is not enough.
    for j in range(8):
        for i in range(8):
            expected = 'white' if (i+j) % 2 == 0 else 'dark'
            if window(project(3.5+8*i, 3.5+8*j), 0) != {expected}:
                return
    if any(window(project(x, y), 2) != {label} for y in (38, 46, 53) for x in range(71, 146, 6)):
        return
    top = [project(x, 13.5) for x in (75.5, 107.5, 139.5)]
    cells = [window(pt, 3) for pt in top]
    if any(len(c) != 1 for c in cells):
        return
    status = [c.pop() for c in cells]
    done = status.count('green')
    if status != (['green']*done+['amber']+['dark']*2)[:3]:
        return
    return {'bar': label, 'status': status, 'completed_green_tiles': done, 'bar_center': [round(cx), round(cy)],
            'tile_centers': top, 'checkerboard_centers': 64, 'register_words': None,
            'interpretation': 'current EL data abort' if label == 'red' else 'other exception or internal check'}


def read(sample, width, height):
    require(1800 <= width <= 8192 and 64 <= height <= 8192 and width*height <= 36000000, 'unsupported dimensions')
    results = [r for candidate in regions(sample, width, height)
               if (r := inspect_patch(sample, width, height, *candidate)) is not None]
    require(len(results) == 1, 'no unique complete terminal fault status')
    return {'scope': 'Check the title separately. Green counts identify painted cells only, not completed reads or PC.',
            'shape': [width, height], 'observation': results[0]}


def inspect(raw):
    width, height = struct.unpack_from('<ii', raw, 18)
    return read(wire.bmp(raw), width, abs(height)) | {'bitmap_sha256': protocol.digest(raw)}


def source(path):
    ext = path.suffix.lower()
    require(path.is_file() and not path.is_symlink() and ext in ('.heic', '.jpg', '.jpeg', '.bmp') and
            0 < path.stat().st_size <= 144 << 20, 'one local original only')
    original = path.read_bytes()
    raw = original
    if ext != '.bmp':
        require(len(original) < 32 << 20, 'unexpected camera file size')
        with tempfile.TemporaryDirectory(dir=ROOT/'build') as temp:
            copy, dest = Path(temp)/('original'+ext), Path(temp)/'view.bmp'
            copy.write_bytes(original)
            subprocess.run(['/usr/bin/sips', '-s', 'format', 'bmp', copy, '--out', dest],
                           check=True, timeout=40, stdout=subprocess.DEVNULL)
            require(0 < dest.stat().st_size <= 144 << 20, 'invalid view size')
            raw = dest.read_bytes()
    return inspect(raw) | {'source_sha256': protocol.digest(original)}


if __name__ == '__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('photo', type=Path)
    print(json.dumps(source(parser.parse_args().photo), indent=2))
