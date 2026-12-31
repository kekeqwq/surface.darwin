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


def read(raw):
    width, height = struct.unpack_from('<ii', raw, 18)
    sample = wire.bmp(raw)
    band = band_for(sample, width, abs(height))
    words, phase = wire.row(sample, band.anchors, 0)
    require(phase == 15 and all(wire.row(sample, band.anchors, n) == (words, phase) for n in (2, 4)),
            'phase or sampling disagreement')
    # Cross-check independent interpolation of the measured ends of each byte.
    for radius in (0, 2, 5):
        data = bytearray()
        for (x, y), (u, v) in band.octets:
            value = 0
            for bit in range(8):
                pix = wire.photo.window(sample, round(x+(u-x)*bit/7), round(y+(v-y)*bit/7), radius)
                diff = median(b-r for r, _, b in pix)
                require(abs(diff) > 80 and median(g for _, g, _ in pix) > 100, 'weak bit color')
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
    if step >= 204:
        result.update(completions_mod_8388608=first & 0x7fffff, timer_interrupt_seen=bool(first & 0x800000),
                      info_hex=f'{detail:08x}')
    return result


def photo(path):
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
        return read(bmp) | {'source_sha256': hashlib.sha256(raw).hexdigest()}


if __name__ == '__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('image', type=Path)
    print(json.dumps(photo(parser.parse_args().image), indent=2))
