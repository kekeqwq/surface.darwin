"""Verify two CRC banks from one photo, then resolve only their reported locations in the staged collection."""
import json
import re
import struct

import collection
import denali_ec0_photo as photo
import denali_request_photo as reader
import denali_request_usb as field
from r0 import require, sha
from sources import ROOT

DIR = ROOT/'build/debug-request-photo-ZKB8rOkn'
JPEG = '618089781a47fb22d9ea45511634b55f2a968fce1db80161d73d9300d4a43190'
BMP = '66cf52f4eb04ea57339a9152d5eebcaaaa7f7a290de2a441e63b4cb746a5a857'
BASE = 0xfffffff007004000
STARTS = (313, 588, 871, 1160, 1484, 1772, 2060, 2350, 2677, 2976, 3273, 3565)
ENDS = (528, 809, 1096, 1387, 1708, 1997, 2285, 2578, 2911, 3210, 3500, 3790)


def crosscheck(sample, y0):
    # Independently read each byte from its two measured endpoint cells, no
    # projective model, no candidate bits selected by CRC or prior build.
    data = bytearray()
    for left, right in zip(STARTS, ENDS, strict=True):
        value = 0
        for bit in range(8):
            x = round(left+(right-left)*bit/7)
            y = round(y0-(x-282)*.024)
            colors = [sample(x+i, y+j) for i in (-4, 0, 4) for j in (-5, 0, 5)]
            require(all(g > 45 and abs(b-r) > 50 for r, g, b in colors) and
                    len({b > r for r, _, b in colors}) == 1, 'inconsistent bit samples')
            value |= (colors[0][2] > colors[0][0]) << bit
        data.append(value)
    return list(struct.unpack('<3I', data))


def sections(image, locations):
    result = {}
    for cmd, pos, length in collection.commands(image, 0, 12):
        if cmd != 0x80000035:
            continue
        va, off, idx = struct.unpack_from('<QQI', image, pos+8)
        require(32 <= idx < length and va == BASE+off, 'bad fileset entry')
        member = image[pos+idx:pos+length].split(b'\0')[0].decode('ascii')
        kind = struct.unpack_from('<I', image, off+12)[0]
        for typ, p, n in collection.commands(image, off, kind):
            if typ != 0x19:
                continue
            seg, v, span, f, size, _, _, count = struct.unpack_from('<16s4Q3I', image, p+8)
            require(n == 72+count*80, 'bad segment')
            for i in range(count):
                key, owner, addr, sz, fo = struct.unpack_from('<16s16sQQI', image, p+72+i*80)
                for name, loc in locations.items():
                    if not addr <= BASE+loc < addr+sz:
                        continue
                    require(name not in result and seg == owner and addr == BASE+fo and v <= addr and
                            addr+sz <= v+span and f <= fo and fo+sz <= f+size <= len(image), 'ambiguous section')
                    result[name] = [member, seg.rstrip(b'\0').decode(), key.rstrip(b'\0').decode(), hex(loc-fo)]
    require(result.keys() == locations.keys(), 'missing location')
    return result


def verify():
    require(sha(DIR/'source.jpg') == JPEG and sha(DIR/'display.bmp') == BMP, 'image changed')
    sample = photo.bmp((DIR/'display.bmp').read_bytes())
    result = reader.decode(sample, [(282, 1318), (2062, 1277), (3823, 1233)],
                           [(282, 1361), (2062, 1320), (3825, 1276)])
    require(result['upper'] == crosscheck(sample, 1318) and result['lower'] == crosscheck(sample, 1361), 'rows disagree')
    request, fault = result['request'], result['fault']
    require(request['operation'] == 'panic' and request['primary_caller'] and request['format_supplied'] and
            result['phase'] == 3, 'not this dispatch')
    record = json.loads((ROOT/'evidence/denali-debug-request-usb.json').read_bytes())
    receipt = ROOT/record['receipt']
    key = field.bundle.PAYLOAD+field.bundle.STEM
    file = receipt.parent/'overlay'/key
    require(sha(receipt) == record['receipt_sha256'] and sha(file) == field.bundle.REQUEST_IMAGE ==
            json.loads(receipt.read_bytes())['read_only_remount_sha256'][key], 'wrong build')
    image = file.read_bytes()
    pc, fmt = fault['kc_offset'], request['text_offset']
    owners = sections(image, {'caller': request['origin_offset'], 'format': fmt, 'trap': pc})
    require(image[fmt:fmt+3] == b'%s\0' and struct.unpack_from('<I', image, pc)[0] == fault['word'], 'format or trap changed')
    build = ROOT/'build'/field.bundle.BUILDS[0]
    unit = build/field.bundle.field.PROFILE
    report = json.loads((build/(unit.name+'-fileset')/'verified.json').read_bytes())
    link = unit/'mach.development.map'
    require(sha(link) == '959899166e84ebee4770db34c9140467400b3c1183e9b90a1c377ecb2152ab6a' and
            report['sha256'] == sha(file), 'wrong link')
    hits = re.findall(r'^(0x\w+)\s+(0x\w+)\s+\[ *\d+\] _DebuggerTrapWithState$',
                      link.read_text(errors='replace'), re.MULTILINE)
    require(len(hits) == 1 and BASE+pc-report['text_delta']-int(hits[0][0], 16) == 0x110 < int(hits[0][1], 16),
            'wrong debugger offset')
    return result | {'section_locations': owners, 'format': '%s', 'runtime_argument_observed': False,
                     'symbol': '_DebuggerTrapWithState+0x110', 'fileset_sha256': sha(file), 'map_sha256': sha(link),
                     'receipt_sha256': sha(receipt), 'photo_sha256': JPEG, 'bitmap_sha256': BMP}


if __name__ == '__main__':
    print(json.dumps(verify(), indent=2))
