"""Read the E004 bank of the EC0 record build only; never try bit repair or search by CRC."""
import struct
from itertools import pairwise
from statistics import median

from denali_ec0_trace import BASE, packet
from r0 import require


def bmp(raw):
    require(raw[:2] == b'BM' and len(raw) >= 54, 'not a BMP')
    off, = struct.unpack_from('<I', raw, 10)
    size, width, height, planes, depth, compression = struct.unpack_from('<IiiHHI', raw, 14)
    require(40 <= size <= off-14 and 0 < width <= 16384 and 0 < abs(height) <= 16384 and
            planes == 1 and depth in (24, 32) and not compression, 'use an uncompressed BGR bitmap')
    pitch = ((width*depth+31)//32)*4
    require(len(raw) >= off+pitch*abs(height), 'truncated photograph')

    def sample(x, y):
        require(0 <= x < width and 0 <= y < abs(height), 'outside photograph')
        index = off+pitch*(height-1-y if height > 0 else y)+x*(depth//8)
        return raw[index:index+3][::-1]
    return sample


def decode(sample, centers, radius=1):
    """Piecewise straight interpolation from separately measured cell centers.

    Supply (display x, photo x, photo y) knots including the green and purple
    delimiters (138 and 2778), plus a point at or beyond the last phase tag.
    The old E014 class display and timer grids cannot be decoded this way.
    """
    require(type(radius) is int and 0 <= radius <= 5 and len(centers) >= 3 and centers[0][0] == 138 and
            2778 in {k[0] for k in centers} and centers[-1][0] >= 2868 and
            all(a < b and x < u for (a, x, _), (b, u, _) in pairwise(centers)),
            'missing, reversed or ambiguous anchors')

    def rgb(position):
        for (a, x, y), (b, u, v) in pairwise(centers):
            if a <= position <= b:
                t = (position-a)/(b-a)
                cx, cy = round(x+t*(u-x)), round(y+t*(v-y))
                colors = [sample(cx+i, cy+j) for i in range(-radius, radius+1) for j in range(-radius, radius+1)]
                return tuple(median(s) for s in zip(*colors, strict=True))
        raise ValueError('missing anchor interval')

    r, g, b = rgb(138)
    require(g-max(r, b) >= 35, 'missing start')
    r, g, b = rgb(2778)
    require(min(r, b)-g >= 35, 'missing end')
    words = [0, 0, 0]
    for n in range(96):
        r, g, b = rgb(138+24*(1+n+n//8+n//32))
        require(abs(r-b) >= 50 and g >= 45, f'uncertain cell {n}')
        words[n//32] |= int(b > r) << (n % 32)
    decoded = packet(*words)
    tags = []
    for i in range(4):
        r, g, b = rgb(2808+20*i)
        require(abs(g-r) >= 35 and max(r, g)-b >= 25, f'uncertain phase {i}')
        tags.append(int(g > r))
    require(tags[0] == 1 and tags[3] == 0, 'not an armed pre-return fault bank')
    return decoded | {'pc': BASE+decoded['kc_offset'], 'words': words, 'tags_without_crc': tags}
