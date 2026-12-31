"""Read one complete two-row GIC ID photo. Neither registration nor classification knows the expected words."""
import argparse
import json
import os
import struct
import subprocess
import tempfile
from itertools import pairwise
from pathlib import Path
from statistics import median

import denali_gic_id as protocol
import denali_wire_photo as wire
from r0 import require
from sources import ROOT


def bit(rgb):
    r, g, b = rgb
    if g > 80 and abs(r-b) > 108 and g-max(r, b) < 45:
        return int(b > r)
    return None


def anchors(sample, w, h, color):
    step = max(2, w//1100)
    start, stop = (0, w*2//5) if color == 'purple' else (w*3//5, w)
    hits = {(x, y) for x in range(start+step//2, stop, step) for y in range(step//2, h, step)
            if wire.marker(sample(x, y)) == color}
    require(len(hits) <= 80000, 'too many candidate markers')
    results = []
    while hits:
        queue, patch = [hits.pop()], []
        while queue:
            x, y = queue.pop()
            patch.append((x, y))
            for pt in ((x-step, y), (x+step, y), (x, y-step), (x, y+step)):
                if pt in hits:
                    hits.remove(pt)
                    queue.append(pt)
        if len(patch) < 20:
            continue
        xs, ys = zip(*patch, strict=True)
        dx, dy = max(xs)-min(xs)+step, max(ys)-min(ys)+step
        if w/220 <= dx <= w/45 and 1.35*dx <= dy <= 3.8*dx and len(xs)*step**2 >= .5*dx*dy:
            results.append((round(median(xs)), round(median(ys)), dx, dy))
    require(len(results) < 36, 'ambiguous fiducials')
    return sorted(results)


def geometry(sample, left, right, w, h):
    x0, y0, w0, h0 = left
    x1, y1, w1, h1 = right
    scale = (x1-x0)/2500
    if not (.75 <= scale <= 4 and .52*w < x1-x0 < .98*w and abs(y1-y0) < .15*(x1-x0) and
            15*scale < min(w0, w1) and max(w0, w1) < 46*scale and
            43*scale < min(h0, h1) and max(h0, h1) < 82*scale and x0 > 135*scale):
        return

    def line(x, dy):
        t = (x-x0)/(x1-x0)
        return round(y0+(y1-y0)*t+dy*(h0+(h1-h0)*t)/60)

    if min(line(x, -16) for x in (x0, x1)) < 4 or max(line(x, 16) for x in (x0, x1)) > h-5:
        return
    rows, status = [], []
    for dy in (-16, 16):
        # Locate every contiguous colored run before classifying a single data bit.
        runs, first = [], None
        for x in range(x0, x1+1):
            active = bit(sample(x, line(x, dy))) is not None
            if active and first is None:
                first = x
            if not active and first is not None:
                if x-first >= 8*scale:
                    runs.append((first, x))
                first = None
        if len(runs) != 112 or not all(8*scale <= b-a <= 23*scale for a, b in runs):
            return
        points = [round((a+b-1)/2) for a, b in runs]
        if not all(.65*scale <= (b-a)/(36 if i % 8 == 0 else 20) <= 1.35*scale
                   for i, (a, b) in enumerate(pairwise(points), start=1)):
            return
        local = (points[15]-points[0])/316
        if not (22 <= (points[0]-x0)/scale <= 53 and 21 <= (x1-points[-1])/scale <= 53):
            return
        xs = [round(points[0]+(u-224)*local) for u in (76, 108, 140)]
        if min(xs) < 4 or any(line(x, dy) < 4 or line(x, dy) > h-5 for x in xs):
            return
        status.append([(x, line(x, dy)) for x in xs])
        rows.append([(x, line(x, dy)) for x in points])
    shifts = [b[0]-a[0] for a, b in zip(*rows, strict=True)]
    if max(map(abs, shifts)) > 10*scale or max(shifts)-min(shifts) > 8*scale:
        return
    return rows, status


def locate(sample, w, h):
    left, right = (anchors(sample, w, h, color) for color in ('purple', 'green'))
    good = [(a, b, result) for a in left for b in right if (result := geometry(sample, a, b, w, h))]
    require(len(good) == 1, 'missing or ambiguous full GIC ID band')
    return good[0]


def read_row(sample, points, radius, projected):
    require(len(points) == 112, 'wrong data length')
    result = bytearray()
    for offset in range(0, 112, 8):
        value = 0
        for i in range(8):
            if projected:
                (x, y), (u, v) = points[offset], points[offset+7]
                pos = round(x+(u-x)*i/7), round(y+(v-y)*i/7)
            else:
                pos = points[offset+i]
            values = {bit(rgb) for rgb in wire.photo.window(sample, *pos, radius)}
            require(values in ({0}, {1}), 'inconsistent cell, no correction')
            value = (value << 1) | values.pop()
        result.append(value)
    return bytes(result)


def read(sample, w, h):
    left, right, (rows, status) = locate(sample, w, h)
    for point, color in [(left, 'purple'), (right, 'green'), *((p, 'green') for bank in status for p in bank)]:
        require(all(wire.marker(rgb) == color for rgb in wire.photo.window(sample, *point[:2], 3)),
                'missing completion or anchor')
    banks = [tuple(read_row(sample, row, r, mode) for row in rows) for r in (0, 2, 3) for mode in (False, True)]
    require(len(set(banks)) == 1, 'interpolation differs from direct reading')
    observed = protocol.unpack(*banks[0])
    return {'scope': 'Two-row pixels only. Verify the manual title and deployment separately.',
            'shape': [w, h], 'anchors': [left, right], 'status': status, 'rows': rows,
            'banks': [v.hex() for v in banks[0]], 'consistent_geometry_radius_pairs': len(banks),
            'observation': observed}


def inspect(data):
    sample = wire.bmp(data)
    w, h = struct.unpack_from('<ii', data, 18)
    return read(sample, w, abs(h)) | {'bitmap_sha256': protocol.digest(data)}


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
