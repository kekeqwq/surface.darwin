"""Verify a complete S138/S139/S140 root work-loop frame. Decode neither title nor hardware provenance."""
import argparse
import hashlib
import json
import os
import struct
import subprocess
import tempfile
from dataclasses import asdict
from pathlib import Path

import denali_frame_photo as frame
import denali_oblique_photo as oblique
import denali_root_loop_pixels as pixels
import denali_wire_photo as wire
from r0 import require
from sources import ROOT

SLOTS = {138: ('green', 'black', 'black'), 139: ('green', 'orange', 'black'),
         140: ('green', 'black', 'green')}


def classify(rgb):
    r, g, b = rgb
    if g > 130 and g-max(r, b) > 65:
        return 'green'
    if r > 168 and g > 92 and r-g > 29 and g-b > 60:
        return 'orange'
    if max(rgb) < 160 and max(rgb)-min(rgb) < 50:
        return 'black'
    raise ValueError('uncertain root-loop color')


def row(sample, band):
    # Independent CRC implementations, fixed geometry, no retries based on a word.
    words, phase = wire.row(sample, band.anchors, 0)
    require(phase == 15 and all(wire.row(sample, band.anchors, n) == (words, phase) for n in (2, 4)),
            'phase or projected bits differ')
    for r in (0, 2, 5):
        require(wire.octets(sample, band, r) == (words, words[2] & 65535), 'octet projection or CRC differs')
    info = pixels.packet(words)
    require(info['phase'] == phase and info['step'] in SLOTS, 'not a root-loop marker')
    return info | {'words': [f'{w:08x}' for w in words], 'crc16': f'{words[-1] & 65535:04x}'}


def slots(sample, band, grid, label):
    # Measure from the S glyph at (10,16) and independently from the (138,16)
    # delimiter. Both must agree at all three results, without assuming a step.
    u, v = label['first_center']
    dx, dy = label['pitch']
    slope = label['slope']
    a, b = band.anchors[0]
    scale = (band.octets[1][1][0]-band.octets[0][0][0])/384
    found, centers = [], []
    for x in (28, 60, 92):
        off, delta = (x-10)*dx/4, (x-138)*scale
        p = round(u+off+grid.shift), round(v+off*slope+8*dy)
        q = round(a+delta+grid.shift), round(b+delta*slope+32*scale)
        require(abs(p[0]-q[0]) <= 5*scale and abs(p[1]-q[1]) <= 7*scale, 'uncertain slot registration')
        seen = {classify(rgb) for point in (p, q) for rgb in wire.photo.window(sample, *point, 3)}
        require(len(seen) == 1, 'unstable root-loop cell')
        found.append(seen.pop())
        centers.append((p, q))
    return tuple(found), centers


def read(sample, width, height):
    band = wire.locate(sample, width, height)
    grid = frame.lower_grid(sample, band)
    pitch = (band.octets[1][1][0]-band.octets[0][0][0])/96
    status = (oblique.fit if 4.85 <= pitch <= 9 else frame.glyphs)(sample, band, grid.shift)
    older = frame.lower(sample, grid)
    observed, centers = slots(sample, band, grid, status)
    data = row(sample, band)
    step = data['step']
    require(status['label'] == f'S{step:03d}' and SLOTS[step] == observed,
            'glyph, three result slots or D2 disagree')
    require(older['lower_42_to_49'] == ['white']*8 and older['lower_126_to_135'] == ['green']*10 and
            older['extra_centers'] == ['green']*2 and older['return_tiles'] == ['cyan']*8,
            'incomplete previous milestones')
    return {'scope': 'Only the root-loop diagnostic pixels. Check the menu and deployment separately.',
            'shape': [width, height], 'glyphs': status, 'observation': data,
            'lower': older | {'root_slots': observed}, 'root_centers': centers,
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
