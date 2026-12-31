"""Read one Denali panic observation: full bank from the wide view, glyphs from the close view."""
import json
import re
import struct
from itertools import pairwise
from statistics import median

import adt
import denali_ec0_photo as photo
import denali_reason_usb as field
from denali_request_photo import row
from r0 import require, sha
from sources import ROOT

DIR = ROOT/'build/panic-reason-photo-qtYp2Tyn'
PINS = {
    'close.jpg': 'cf8b483141e9601b4b61e0bbfea0ee986839937a0fafa194aff7a86bd9643de7',
    'close.bmp': 'f5ef04b1b6bcdd21a9f0fdadf1cf0ce2db62c57f302a18c6c6b6381faf29fed2',
    'wide.jpg': 'b43e04ab584e5bceba38f26de6bbcc9563a2e582e1503c9ad7105d11e486ade6',
    'wide.bmp': '3751654772eec84638a108b611ade23bec53b39f6f93c2c84408bcfdd6b3ac14',
}
RECEIPT = '1785a8533a6fdaec41417574005cb151b55af8ee0ea843af26d17b1a71a059dd'
GLYPHS = [(0, 664), (2, 780), (9, 1198), (14, 1506), (20, 1884), (22, 2012), (27, 2338), (29, 2470),
          (34, 2807), (39, 3152), (40, 3221)]
BANK = [(138, 417, 1429), (594, 973, 1419), (1050, 1541, 1411), (1482, 2094, 1402),
        (1938, 2689, 1393), (2370, 3265, 1382), (2778, 3821, 1374), (2868, 3942, 1371)]


def font():
    header = ROOT/'probe/denali_reason.h'
    pin = json.loads((ROOT/'evidence/denali-panic-reason-candidate.json').read_bytes())['inputs']['probe/denali_reason.h']
    require(sha(header) == pin, 'observer font drift')
    block = header.read_text().split('glyph[26][7] = {')[1].split('};')[0]
    table = {tuple(map(int, s.split(','))): chr(65+i) for i, s in enumerate(re.findall(r'\{([0-9,]+)\}', block))}
    require(len(table) == 26, 'missing letters')
    return table | {(0,)*7: ' ', (0, 0, 4, 0, 0, 4, 0): ':', (0, 0, 0, 31, 0, 0, 0): '-'}


def glyphs(sample, table, radius):
    # Use the measured stroke centers. Require exact 5x7 bitmaps, not a nearest match or vocabulary.
    span = range(-radius, radius+1)
    result = ''
    for i in range(41):
        a, b = next((a, b) for a, b in pairwise(GLYPHS) if a[0] <= i <= b[0])
        x = a[1]+(i-a[0])*(b[1]-a[1])/(b[0]-a[0])
        y = 1231-(x-664)*.0085

        def bit(col, line, x=x, y=y, i=i):
            u, v = round(x+(9.73+i*.046)*col), round(y+(10.8+i*.028)*line)
            pixels = [sample(u+m, v+n) for m in span for n in span]
            return int(median(g if i < 2 else min(r, g, b) for r, g, b in pixels) > 153)

        bits = tuple(sum(bit(c, j) << (2-c) for c in range(-2, 3)) for j in range(-3, 4))
        require(bits in table, f'unrecognized glyph {i}')
        result += table[bits]
    return result


def decode(wide, close):
    table = font()
    readings = [glyphs(close, table, r) for r in (0, 1, 2)]
    require(len(set(readings)) == 1 and readings[0].startswith('L:'), 'inconsistent text or different source')
    # End glyph is a low purple dot, not a T. Check the retained upper tags separately.
    r, g, b = wide(3822, 1350)
    require(min(r, b)-g > 24 and max(wide(3822, 1319)) < 130 and
            all((g-r if i < 2 else r-g) > 45 for i, (r, g, _) in enumerate(wide(x, 1333) for x in (3860, 3888, 3914, 3941))),
            'end marker or upper phase changed')
    bank = [photo.decode(wide, BANK, r) for r in (0, 2, 5)]
    base = bank[0]
    require(base == bank[1] == bank[2] and base['tags_without_crc'] == [1, 1, 0, 0] and
            all(row(wide, [(417, 1429), (2094, 1402), (3821, 1374)], r) == (base['words'], 3) for r in (0, 2, 4)),
            'lower phase or independent geometry mismatch')
    return base | {'visible': readings[0], 'truncation_marker': False, 'text_crc': False}


def verify():
    require(all(sha(DIR/k) == digest for k, digest in PINS.items()), 'photo drift')
    output = decode(*(photo.bmp((DIR/name).read_bytes()) for name in ('wide.bmp', 'close.bmp')))
    bundle = field.bundle
    receipt = field.WORK/'usb-readback.json'
    require(sha(receipt) == RECEIPT, 'other test USB revision')
    hashes = json.loads(receipt.read_bytes())['read_only_remount_sha256']
    name = bundle.PAYLOAD+bundle.STEM
    image = field.WORK/'overlay'/name
    tree = image.with_name(image.name+'.adt')
    require(sha(image) == hashes[name] == bundle.REASON_IMAGE and sha(tree) == hashes[name+'.adt'] and
            hashes[name+'.trustcache'] == bundle.span.CACHE and
            adt.normalized_adt(tree.read_bytes()) == bundle.live.bounds.field_adt(bundle.ORIGINAL.read_bytes()) and
            all('crypto-hash-method' not in props for props in adt.decode(tree.read_bytes()).values()), 'wrong field inputs')
    unit = ROOT/'build'/bundle.BUILDS[0]/bundle.field.PROFILE
    link = unit/'mach.development.map'
    report = json.loads((unit.parent/(unit.name+'-fileset')/'verified.json').read_bytes())
    require(sha(link) == 'e308e933c96d454f42c2f8b0126241518738aff4bfe36fd9cb515428b1546b51' and
            report['sha256'] == bundle.REASON_IMAGE, 'other map')
    hits = re.findall(r'^(0x\w+)\s+(0x\w+)\s+\[ *63\] _DebuggerTrapWithState$',
                      link.read_text(errors='replace'), re.MULTILINE)
    with image.open('rb') as stream:
        stream.seek(output['kc_offset'])
        require(len(hits) == 1 and output['pc']-report['text_delta']-int(hits[0][0], 16) == 0x124 < int(hits[0][1], 16)
                and output['word'] == struct.unpack('<I', stream.read(4))[0] == 0xe7ffdeff, 'wrong trap or symbol')
    return output | {'fileset_sha256': bundle.REASON_IMAGE, 'map_sha256': sha(link), 'receipt_sha256': RECEIPT,
                     'symbol': '_DebuggerTrapWithState+0x124', 'method_present': False, 'photos': PINS}


if __name__ == '__main__':
    print(json.dumps(verify(), indent=2))
