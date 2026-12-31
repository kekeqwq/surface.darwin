"""Replay one Denali photo, bind its packet to the deployed file and the matching XNU link map."""
import json
import re
from pathlib import Path

import denali_ec0_photo as photo
import denali_ec0_usb as field
from r0 import require, sha
from sources import ROOT

DIR = ROOT/'build/ec0-record-photo-a840VSce'
JPEG = 'e6d757d8b69af60da96cbfb3bd2664f260fef36eb86e496d7d0d38011a487a44'
ANCHORS = [(0, 433), (1, 460), (8, 660), (10, 716), (17, 917), (19, 974), (26, 1179), (28, 1236),
           (35, 1445), (38, 1534), (45, 1745), (47, 1805), (54, 2020), (56, 2081), (63, 2298),
           (65, 2361), (72, 2580), (75, 2676), (82, 2901), (84, 2965), (91, 3194), (93, 3258),
           (100, 3490), (102, 3556), (109, 3789), (110, 3824)]


def projection(sample):
    # Independently sample a projective line through slot 0, slot 56 and slot 110.
    a = (3391*56/1648-110)/54
    def rgb(slot):
        t = slot/110
        x = round(433+3391*t/(1+a*(1-t)))
        y = round(1412-16*(x-433)/3391)
        return tuple(sum(c)//9 for c in zip(*(sample(x+dx, y+dy) for dx in (-5, 0, 5)
                                                for dy in (-6, 0, 6)), strict=True))
    first, last = rgb(0), rgb(110)
    require(first[1] > max(first[0], first[2])+35 and min(last[0], last[2]) > last[1]+35, 'bad delimiters')
    words = []
    slot = 1
    for _ in range(3):
        word = 0
        for byte in range(4):
            for bit in range(8):
                r, g, b = rgb(slot)
                require(abs(b-r) > 60 and g > 50, 'ambiguous slot')
                word |= int(b > r) << (byte*8+bit)
                slot += 1
            slot += 1
        words.append(word)
        slot += 1
    tags = []
    for j in range(4):
        r, g, b = rgb(110+(30+20*j)/24)
        require(abs(g-r) > 35 and max(r, g)-b > 25, 'ambiguous phase')
        tags.append(int(g > r))
    return words, tags


def decode():
    require(sha(DIR/'source.jpg') == JPEG, 'wrong photo')
    sample = photo.bmp((DIR/'display.bmp').read_bytes())
    centers = [(138+24*i, x, round(1412-(x-434)*.0046)) for i, x in ANCHORS]+[(2868, 3950, 1396)]
    r = photo.decode(sample, centers, 0)
    require(all(r == photo.decode(sample, centers, radius) for radius in (2, 5)) and
            projection(sample) == (r['words'], r['tags_without_crc']), 'photo samples disagree')
    return r


def verify():
    r = decode()
    usb = json.loads((ROOT/'evidence/denali-ec0-field-usb.json').read_bytes())
    receipt = ROOT/usb['receipt']
    key = 'EFI/UniXNU/Payloads/ec0-record.macho'
    image = receipt.parent/'overlay'/key
    require(sha(receipt) == usb['receipt_sha256'] and
            json.loads(receipt.read_bytes())['read_only_remount_sha256'][key] == sha(image) == field.bundle.FIELD_IMAGE,
            'not the verified readback')
    with image.open('rb') as f:
        f.seek(r['kc_offset'])
        require(int.from_bytes(f.read(4), 'little') == r['word'] == 0xe7ffdeff, 'different trap instruction')
    base = ROOT/'build'/field.bundle.BUILDS[0]
    unit = base/field.bundle.field.PROFILE
    linker = unit/'mach.development.map'
    files = base/(unit.name+'-fileset')
    report = json.loads((files/'verified.json').read_bytes())
    require(sha(files/'kernel.macho') == report['sha256'] == sha(image) and report['text_delta'] == 0x4648000 and
            sha(linker) == 'd78abed0df6c2b28f10fa0970a5fbe1ce51a291dae89048eb499c39601d0d078', 'link drift')
    pc = r['pc']-report['text_delta']
    text = linker.read_text(errors='replace')
    hits = [(name, int(i), pc-int(addr, 16)) for addr, size, i, name in
            re.findall(r'^(0x\w+)\s+(0x\w+)\s+\[ *(\d+)\] (\S+)$', text, re.MULTILINE)
            if int(addr, 16) <= pc < int(addr, 16)+int(size, 16)]
    require(hits == [('_DebuggerTrapWithState', 63, 0xf0)] and re.search(r'^\[ 63\] .*/osfmk/DEVELOPMENT/debug.o$', text, re.MULTILINE),
            'ambiguous XNU owner')
    src = Path(field.bundle.field.TREE)/'.cache/xnu-work/osfmk/kern/debug.c'
    require(sha(src) == 'fd749f59d773dac9cb95f8183ff9dece13f2ae2888f5da6f2efd9197acc9e5b0' and
            src.read_text().splitlines()[178] == '#define TRAP_DEBUGGER __asm__ volatile(".long 0xe7ffdeff")' and
            src.read_text().splitlines()[756].strip() == 'TRAP_DEBUGGER;', 'unexpected source trap')
    return r | {'photo_sha256': JPEG, 'bitmap_sha256': sha(DIR/'display.bmp'), 'fileset_sha256': sha(image),
                'map_sha256': sha(linker), 'source_sha256': sha(src), 'text_delta': report['text_delta'],
                'linked_pc': pc, 'symbol': hits[0][0], 'symbol_offset': hits[0][2], 'receipt_sha256': sha(receipt)}


if __name__ == '__main__':
    print(json.dumps(verify(), indent=2))
