"""Read a Recovery D3 packet in a full-width Surface photograph, independent of the menu text."""
import argparse
import binascii
import hashlib
import json
import os
from pathlib import Path
from statistics import median
import struct
import subprocess
import tempfile

from denali_match_map_photo import band_for, wire
from r0 import require
from sources import ROOT


def tile(diff, green, glare):
    # A bright reflection lowers red/blue contrast but also raises green.
    # Accept these pale tiles only in explicitly requested full-width photos.
    return (abs(diff)>80 and green>100) or (glare and abs(diff)>50 and green>180)


def isolated_band(sample, width, height, *, cropped_phase=False, glare=False):
    # A cyan status glyph may touch the last tile of an octet. Restrict only
    # the geometric edge search to the upper row. All subsequent measurements,
    # including colors, tags and the CRC, use the original bitmap.
    require(1800 <= width <= 8192 and 64 <= height <= 8192 and width*height <= 36000000, 'shape')
    matches = []
    greens = wire.patches(sample, width, height, 'green')
    purples = wire.patches(sample, width, height, 'purple')
    for start in greens:
        for end in purples:
            x0, y0 = start[:2]
            x1, y1 = end[:2]
            def edge(x, y):
                if abs((y-y0)*(x1-x0)-(y1-y0)*(x-x0))*220 > (x1-x0)**2:
                    return (0, 0, 0)
                r, g, b = sample(x, y)
                if tile(r-b, g, glare) and g-max(r, b) < 45:
                    return (255, 160, 35) if r > b else (0, 200, 255)
                return r, g, b
            band = wire.strip(edge, width, height, start, end, cropped_phase=cropped_phase)
            if band:
                matches.append(band)
    require(len(matches) == 1, 'incomplete or ambiguous upper row')
    return matches[0]


def by_word(sample, band, radius, *, glare=False):
    """Allow camera distortion across the full row. Use the four measured
    octets of each word as a group, independently of the byte-level check.
    """
    require(len(band.octets) == 12 and 2 <= len(band.tags) <= 4, 'incomplete row')
    decoded = []
    for i in range(3):
        x, y = band.octets[4*i][0]
        u, v = band.octets[4*i+3][1]
        value = 0
        for n in range(32):
            # 32 tiles and three one-tile gaps span 34 centre intervals.
            t = (n+n//8)/34
            pix = wire.photo.window(sample, round(x+(u-x)*t), round(y+(v-y)*t), radius)
            diff = median(b-r for r, _, b in pix)
            require(tile(diff, median(g for _, g, _ in pix), glare), 'weak word color')
            value |= int(diff > 0) << n
        decoded.append(value)
    require(all(g > 140 and g-max(r, b) > 55 for t in band.tags
                for r, g, b in wire.photo.window(sample, *t, radius)), 'word phase color')
    return decoded, 15 if len(band.tags) == 4 else None


def read(raw, *, isolate=False, local=False, cropped_phase=False, glare=False):
    require(not glare or (isolate and local and not cropped_phase), 'glare needs full local row')
    width, height = struct.unpack_from('<ii', raw, 18)
    sample = wire.bmp(raw)
    require(not cropped_phase or (isolate and local), 'crop requires local upper-row decoding')
    band = (isolated_band(sample, width, abs(height), cropped_phase=cropped_phase, glare=glare) if isolate
            else band_for(sample, width, abs(height)))
    def project(radius):
        return by_word(sample, band, radius, glare=glare) if local else wire.row(sample, band.anchors, radius)
    words, phase = project(0)
    require((phase == 15 or (cropped_phase and phase is None)) and
            all(project(n) == (words, phase) for n in (2, 4)),
            'phase or sampling disagreement')
    # Cross-check independent interpolation of the measured ends of each byte.
    for radius in (0, 2, 5):
        data = bytearray()
        for (x, y), (u, v) in band.octets:
            value = 0
            for bit in range(8):
                pix = wire.photo.window(sample, round(x+(u-x)*bit/7), round(y+(v-y)*bit/7), radius)
                diff = median(b-r for r, _, b in pix)
                require(tile(diff, median(g for _, g, _ in pix), glare), 'weak bit color')
                value |= int(diff > 0) << bit
            data.append(value)
        require(tuple(words) == struct.unpack('<III', data) and
                binascii.crc_hqx(data[:8]+data[10:], 65535) == int.from_bytes(data[8:10], 'little'),
                'bad packet or CRC')
        require(all(g > 140 and g-max(r, b) > 55 for t in band.tags
                    for r, g, b in wire.photo.window(sample, *t, radius)), 'phase color')
    first, detail, trailer = words
    step = (trailer >> 16) & 255
    require(first >> 24 == 0xd3 and trailer >> 24 == 255 and step >= 150, 'not a D3 packet')
    result = {'bitmap_sha256': hashlib.sha256(raw).hexdigest(), 'pixels': [width, abs(height)],
              'anchors': band.anchors, 'words': [f'{n:08x}' for n in words],
              'phase': phase, 'crc16': f'{trailer&65535:04x}', 'step': step}
    if glare:
        result['glare'] = 'Allow absolute red-blue contrast >50 only if green >180'
    if phase is None:
        result.update(visible_green_phase_tiles=len(band.tags), cropped_phase=True)
    if step >= 204:
        result.update(completions_mod_8388608=first & 0x7fffff, timer_interrupt_seen=bool(first & 0x800000),
                      info_hex=f'{detail:08x}')
    return result


def bitmap(path):
    require(path.is_file() and not path.is_symlink() and path.suffix.lower() in ('.heic', '.jpg', '.jpeg', '.bmp')
            and path.stat().st_size < (144 if path.suffix.lower() == '.bmp' else 32) << 20, 'local camera file')
    raw = path.read_bytes()
    with tempfile.TemporaryDirectory(dir=ROOT/'build') as tmp:
        if path.suffix.lower() == '.bmp':
            bmp = raw
        else:
            src = Path(tmp)/('image'+path.suffix)
            src.write_bytes(raw)
            dest = Path(tmp)/'screen.bmp'
            subprocess.run(['/usr/bin/sips', '-s', 'format', 'bmp', src, '--out', dest],
                           check=True, timeout=40, stdout=subprocess.DEVNULL)
            require(dest.stat().st_size <= 144 << 20, 'large bitmap')
            bmp = dest.read_bytes()
    return bmp, hashlib.sha256(raw).hexdigest()


def photo(path, *, isolate=False, local=False, cropped_phase=False):
    bmp, source = bitmap(path)
    info = read(bmp, isolate=isolate, local=local, cropped_phase=cropped_phase)
    info['source_sha256'] = source
    if isolate:
        info['geometry'] = 'upper row only'
    if local:
        info['projection'] = 'individual words and octets'
    return info


if __name__ == '__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('image', type=Path)
    parser.add_argument('--isolate', action='store_true', help='limit geometry detection to the upper row')
    parser.add_argument('--local', action='store_true', help='measure each 32-bit group independently')
    parser.add_argument('--cropped-phase', action='store_true', help='allow a clipped phase marker, reported unknown')
    args = parser.parse_args()
    print(json.dumps(photo(args.image, isolate=args.isolate, local=args.local, cropped_phase=args.cropped_phase), indent=2))
