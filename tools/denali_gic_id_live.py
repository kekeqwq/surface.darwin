"""Decode the returned GIC ID field photo using dark octet separators. No guessed or repaired bits."""
import json
import os
import sys
from itertools import groupby
from pathlib import Path

import denali_gic_id_photo as photo
import denali_gic_id_receipt as receipt
from denali_protection_evidence import record
from r0 import require, sha
from sources import ROOT

PHOTO = ROOT/'build/gic-id-photo-aQVwpI4z'
OUTPUT = ROOT/'evidence/denali-gic-id-live.json'
SOURCE = '4fa3c6e294666eee8e73984fccefaaa81e7709b1df7489cb061f4b77bd7bc4b3'
BITMAP = '2ebaaf532ba1d5e3ba6d04955b9e729736b84bb0eb4e3d1afbfaa5ae6394df9a'
USB = '4a5ba122f761d66ee6c8b9eb54330b72bc75d5f17f3c87ea86b11b6d05cc5b66'
RAW = '5feee8401a1cdf7e1085285be5f443bc89a58f56c55c06f908df96110fb1dab8'
TITLE = 'Denali GIC ID - read-only terminal test'


def points(s, y, threshold):
    # X bounds are the measured purple and green fiducials, not data edges.
    gaps = []
    for dark, xs in groupby(range(388, 3840), lambda x: max(s(x, y)) < threshold):
        coords = list(xs)
        if dark and len(coords) >= 14:
            gaps.append((coords[0], coords[-1]))
    require(len(gaps) == 15 and all(14 <= b-a+1 <= 35 for a, b in gaps), 'unclear octet gaps')
    result = []
    for (_, a), (b, _) in zip(gaps, gaps[1:]):
        require(191 <= b-a <= 235, 'octet width')
        result.extend((round(a+(b-a)*(8+20*i)/156), y) for i in range(8))
    return result


def verify():
    raw = receipt.WORK/'usb-readback.json'
    require(sha(PHOTO/'source.HEIC') == SOURCE and sha(PHOTO/'display.bmp') == BITMAP and
            sha(receipt.OUTPUT) == USB and sha(raw) == RAW, 'wrong image or receipt')
    prior = json.loads(receipt.OUTPUT.read_bytes())
    after = json.loads(raw.read_bytes())['read_only_remount_sha256']
    require(prior['manual_entry'] == TITLE == receipt.bundle.TITLE and prior['receipt_sha256'] == RAW and
            prior['ejected'] and len(after) == 150 and prior['overlay_sha256'].items() <= after.items(),
            'other menu or readback')
    s = photo.wire.bmp((PHOTO/'display.bmp').read_bytes())
    for x, y, tag in ((388, 1015, 'purple'), (3839, 1021, 'green'),
                      *((u, v, 'green') for u in (231, 275, 320) for v in (993, 1036))):
        require(all(photo.wire.marker(rgb) == tag for rgb in photo.wire.photo.window(s, x, y, 4)), 'status mismatch')
    pairs = [tuple(photo.read_row(s, points(s, y, cap), 3, False) for y in ys)
             for cap in (170, 190, 200) for ys in ((993, 1036), (997, 1039))]
    require(len(set(pairs)) == 1, 'ambiguous photo')
    item = photo.protocol.unpack(*pairs[0])
    return {'source': 'IMG_0294.HEIC', 'source_sha256': SOURCE, 'bitmap_sha256': BITMAP,
            'decoder_sha256': sha(Path(__file__)), 'usb_evidence_sha256': USB, 'receipt_sha256': RAW,
            'manual_entry_seen': TITLE, 'green_checks': 6, 'matching_separator_samples': len(pairs),
            'repaired_bits': 0, 'banks': [bank.hex() for bank in pairs[0]], 'observation': item,
            'reads': [{'register': name, 'address': hex(address), 'value': '0x'+word}
                      for name, address, word in zip(photo.protocol.NAMES, photo.protocol.ADDR, item['words'], strict=True)],
            'scope': 'Standalone single-CPU marker. Title checked visually. No XNU, interrupt delivery or SSD result.'}


if __name__ == '__main__':
    os.umask(0o077)
    require(len(sys.argv) == 1, 'one pinned photo')
    record(OUTPUT, verify())
