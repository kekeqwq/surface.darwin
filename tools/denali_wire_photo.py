"""Measure a Denali D2 band from one original-sized bitmap. No title recognition or hardware attestation."""
import argparse
import hashlib
import json
import struct
from dataclasses import asdict, dataclass
from itertools import pairwise
from pathlib import Path
from statistics import median

import denali_interval_photo as photo
from denali_ec0_photo import bmp
from denali_hint_live import octets
from denali_prematch_pixels import packet
from denali_request_photo import row
from r0 import require

Point = tuple[int, int]


@dataclass(frozen=True)
class Band:
    anchors: tuple[Point, Point, Point]
    octets: tuple[tuple[Point, Point], ...]
    tags: tuple[Point, ...]


def marker(rgb):
    r, g, b = rgb
    if g > 128 and g-max(r, b) > 55:
        return 'green'
    if min(r, b) > 135 and min(r, b)-g > 45:
        return 'purple'
    return None


def data_color(rgb):
    r, g, b = rgb
    return g > 100 and abs(r-b) > 110 and g-max(r, b) < 45


def patches(sample, width, height, color):
    """Measure possible delimiters on a sparse square grid. No stage or checksum is inspected."""
    stride = max(2, width//920)
    left, right = (0, width*2//5) if color == 'green' else (width*3//5, width)
    grid = {(x, y) for y in range(stride//2, height, stride) for x in range(left+stride//2, right, stride)
            if marker(sample(x, y)) == color}
    require(len(grid) <= 80000, 'too many candidate pixels')
    points = []
    while grid:
        todo = [grid.pop()]
        found = []
        while todo:
            x, y = todo.pop()
            found.append((x, y))
            for xy in ((x-stride, y), (x+stride, y), (x, y-stride), (x, y+stride)):
                if xy in grid:
                    todo.append(xy)
                    grid.remove(xy)
        if len(found) < 9:
            continue
        xs, ys = zip(*found, strict=True)
        dx, dy = max(xs)-min(xs)+stride, max(ys)-min(ys)+stride
        if width/330 <= dx <= width/80 and .65*dx < dy < 2.1*dx and len(found)*stride**2 > .48*dx*dy:
            points.append((round(median(xs)), round(median(ys)), dx, dy))
    require(len(points) <= 80, 'ambiguous marker regions')
    return points


def strip(sample, width, height, green, purple, *, cropped_phase=False):
    x0, y0, w0, h0 = green
    x1, y1, w1, h1 = purple
    pitch = (x1-x0)/110
    if not (max(16, width/200) <= pitch <= width/110 and abs(y1-y0) < .15*(x1-x0) and
            .45*pitch <= min(w0, w1, h0, h1) and max(w0, w1, h0, h1) <= 1.65*pitch and
            x0 > 5*pitch and x1+(2 if cropped_phase else 4)*pitch < width):
        return None

    def cy(x):
        return round(y0+(x-x0)*(y1-y0)/(x1-x0))

    # Eleven byte gaps, with an extra slot after each complete 32-bit word.
    colored = [x for x in range(round(x0+.38*pitch), round(x1-.38*pitch)) if data_color(sample(x, cy(x)))]
    if not colored:
        return None
    gaps = [(a, b) for a, b in pairwise(colored) if b-a > .54*pitch]
    if len(gaps) != 11 or not all(abs((b-a)/pitch-(2 if j in (4, 8) else 1)) < .50
                                  for j, (a, b) in enumerate(gaps, 1)):
        return None
    starts = [colored[0], *(b for _, b in gaps)]
    ends = [*(a for a, _ in gaps), colored[-1]]
    pairs = []
    for a, b in zip(starts, ends, strict=True):
        if not 6.5*pitch < b-a < 9.2*pitch:
            return None
        # Seven whole pitches plus a final 20-pixel tile; find centers without reading any bit values.
        dx = (b-a+1)*10/188
        pair = []
        for x in (round(a+dx-.5), round(b-dx+.5)):
            y = cy(x)
            if not data_color(sample(x, y)):
                return None
            top = bottom = y
            while top > 0 and y-top < pitch and data_color(sample(x, top-1)):
                top -= 1
            while bottom+1 < height and bottom-y < pitch and data_color(sample(x, bottom+1)):
                bottom += 1
            if not .50*pitch < bottom-top+1 < 1.60*pitch:
                return None
            pair.append((x, round((top+bottom)/2)))
        pairs.append(tuple(pair))
    scale = (pairs[-1][1][0]-pairs[-2][1][0])/(9*24)
    tags = tuple((x, cy(x)) for x in (round(x1+scale*(30+20*i)) for i in range(4)))
    if cropped_phase:
        # All data and the end delimiter are required. Never fill in a missing phase bit.
        tags = tuple((x, y) for x, y in tags if x+5 < width)
        if len(tags) < 2:
            return None
    if tags[-1][0]+5 >= width or not all(5 <= y < height-5 for _, y in tags):
        return None
    return Band(((x0, y0), pairs[6][0], (x1, y1)), tuple(pairs), tags)


def locate(sample, width, height):
    require(1800 <= width <= 8192 and 64 <= height <= 8192 and width*height <= 36000000, 'unsupported resolution')
    green = patches(sample, width, height, 'green')
    purple = patches(sample, width, height, 'purple')
    matches = [band for g in green for p in purple if (band := strip(sample, width, height, g, p)) is not None]
    require(len(matches) == 1, 'expected one complete, unambiguous 12-byte color band')
    return matches[0]


def read(sample, band):
    # Both readers must agree. Do not move a center in response to a failed CRC.
    measurements = [row(sample, band.anchors, r) for r in (0, 2, 4)]
    words, flags = measurements[0]
    require(all(m == (words, flags) for m in measurements), 'projection readings disagree')
    for radius in (0, 2, 5):
        if flags == 15:
            # Four green centers must also be green at every pixel of all four local patches.
            data, crc = octets(sample, band, radius)
            require((data, crc) == (words, words[2] & 65535), 'independent octet readings disagree')
        else:
            require(photo.by_byte(sample, band, radius) == (words, flags), 'independent tag readings disagree')
    info = packet(words)
    require(info['phase'] == flags, 'phase tags disagree')
    return info | {'words': [f'{n:08x}' for n in words], 'crc16': f'{words[-1] & 0xffff:04x}'}


def inspect(raw):
    sample = bmp(raw)
    width, height = struct.unpack_from('<ii', raw, 18)
    band = locate(sample, width, abs(height))
    return {'scope': 'Upper D2 color band only. Check the title, glyphs, lower row and deployment independently.',
            'bitmap_sha256': hashlib.sha256(raw).hexdigest(), 'shape': [width, abs(height)], 'measured': asdict(band),
            'observation': read(sample, band)}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('bitmap', type=Path, help='explicit path to a local uncompressed BMP')
    path = parser.parse_args().bitmap
    require(path.is_file() and not path.is_symlink() and path.stat().st_size <= 144 << 20, 'local bitmap required')
    print(json.dumps(inspect(path.read_bytes()), indent=2))
