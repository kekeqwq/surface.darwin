"""Read only the provided HEIC decode. No inference from the prior S130 geometry."""
import json
import os
import struct
import sys
from statistics import median

import denali_hint_menu as menu
import denali_hint_receipt as receipt
import denali_hint_usb as release
import denali_interval_photo as photo
from denali_ec0_photo import bmp
from denali_protection_bundle import tcg
from denali_protection_evidence import record
from r0 import require, sha
from sources import ROOT

DIR = ROOT/'build/hint-photo-TfDSUuOC'
OUTPUT = ROOT/'evidence/denali-hint-live.json'
PHOTOS = {'source.HEIC': '7a3d3f6182100ae346a11bc06ea36b638b41bb45b385a0c7c9ce9f528376a50a',
          'display.bmp': 'be9d8bdfcfed35836ef45b482eb95234319d429e0854bd1f7b76d13fd9aebd2b'}
USB = 'eea77194df2ec0983df28d212e7e426199695aaf3b45e74a006a3936deb6033d'
RECEIPT = 'a8b9f58465e9a40d3af332d6b0e7876a4b0fd890f191181530113918b4c1794f'
GEOMETRY = photo.Measurement(
    glyphs=((85, 894), (117, 894), (149, 894), (181, 894)), pitch=(5.34, 5.5),
    anchors=((255, 894), (2052, 886), (3812, 879)),
    octets=(((286, 894), (510, 893)), ((574, 892), (797, 891)), ((862, 891), (1085, 890)),
            ((1149, 890), (1375, 889)), ((1470, 889), (1697, 888)), ((1761, 888), (1987, 887)),
            ((2052, 886), (2279, 886)), ((2343, 885), (2571, 884)), ((2670, 884), (2897, 883)),
            ((2963, 883), (3191, 882)), ((3256, 881), (3484, 880)), ((3551, 880), (3779, 879))),
    tags=((3859, 879), (3884, 879), (3910, 879), (3935, 879)),
    milestones=((265, 935), (350, 935), (435, 934), (520, 934), (605, 934), (690, 933), (775, 933), (860, 933)),
    progress=((931, 932), (953, 932), (974, 932), (995, 932), (1017, 932),
              (1038, 932), (1060, 931), (1081, 931), (1102, 931), (1124, 931)),
    returns=((2839, 924), (2926, 924), (3013, 923), (3100, 923), (3187, 922), (3274, 922), (3361, 922), (3448, 921)))


def status(pixel, geom, radius):
    # White strokes bloom into the old EFI text. One fixed decision band for all
    # 140 cells. Require an exact font match at both ends, no nearest character.
    require(radius in (0, 1, 2), 'wrong radius')
    table, label = photo.font(), ''
    dx, dy = geom.pitch
    dark, light = 0, 255
    for x, y in geom.glyphs:
        rows = []
        for j in range(-3, 4):
            line = 0
            cy = round(y+j*dy)
            for i in range(-2, 3):
                cx = round(x+i*dx)+round((cy-894)*0.06)
                value = median(map(min, photo.window(pixel, cx, cy, radius)))
                require(value <= 202 or value >= 212, 'ambiguous stroke')
                if value >= 212:
                    light = min(light, value)
                else:
                    dark = max(dark, value)
                line = (line << 1) | int(value >= 212)
            rows.append(line)
        require(tuple(rows) in table, 'unrecognized glyph')
        label += table[tuple(rows)]
    return label, [dark, light]


def octets(pixel, geom, radius):
    # Use separately measured endpoints. Check every tag pixel despite
    # glare on the right. Do not mix tag decisions into the CRC check.
    require(radius in (0, 2, 5), 'wrong radius')
    data = bytearray()
    for (x, y), (u, v) in geom.octets:
        byte = 0
        for i in range(8):
            area = photo.window(pixel, round(x+(u-x)*i/7), round(y+(v-y)*i/7), radius)
            delta = median(b-r for r, _, b in area)
            require(abs(delta) > 110 and median(g for _, g, _ in area) > 100, 'ambiguous color')
            byte |= int(delta > 0) << i
        data.append(byte)
    crc = 0xffff
    for value in data[:8]+data[10:]:
        crc ^= value << 8
        for _ in range(8):
            crc = ((crc << 1) ^ (0x1021 if crc & 0x8000 else 0)) & 65535
    require(crc == int.from_bytes(data[8:10], 'little'), 'byte CRC mismatch')
    for point in geom.tags:
        require(all(g > 160 and g-r >= 75 and g-b >= 60 for r, g, b in photo.window(pixel, *point, radius)),
                'incomplete green tag')
    return list(struct.unpack('<III', data)), crc


def decode(pixel):
    GEOMETRY.check()
    glyphs = [status(pixel, GEOMETRY, r) for r in (0, 1, 2)]
    require(len({s for s, _ in glyphs}) == 1 and glyphs[0][0] == 'S049', 'wrong status')
    label = glyphs[0][0]
    tiles = photo.lower(pixel, GEOMETRY)
    packet = photo.interval.decode(pixel, GEOMETRY.anchors, label)
    require(packet['label_matches'] and packet['step'] == 49 and packet['kind'] == 'counts' and
            packet['phase'] == 15 and packet['words'] == [0xd2bb0201, 0, 0xff312c30], 'not this observation')
    for radius in (0, 2, 5):
        words, crc = octets(pixel, GEOMETRY, radius)
        require(words == packet['words'] and crc == words[-1] & 0xffff, 'independent readings disagree')
    require(tiles == {'lower_42_to_49': ['white']*8, 'lower_126_to_135': ['green']*10,
                      'return_tiles': ['cyan']*8}, 'inconsistent progress')
    return packet | tiles | {'label': label, 'crc16': crc, 'glyph_dark_max_light_min': [v for _, v in glyphs],
                             'tag_rgb': [list(pixel(*p)) for p in GEOMETRY.tags]}


def baseline():
    require(sha(receipt.OUTPUT) == USB and sha(release.WORK/'usb-readback.json') == RECEIPT and
            json.loads(receipt.OUTPUT.read_bytes()) == receipt.verify(), 'unverified prior deployment')
    return json.loads((release.WORK/'usb-readback.json').read_bytes())['read_only_remount_sha256']


def boundaries(data):
    boot = tcg.pins.BODIES[tcg.BOOT][0]
    mark = tcg.pins.BODIES[tcg.MARK][0]
    sites = {'machine_lockdown': (0x418, tcg.LOCK), 's049': (0x420, tcg.MARK),
             'list_tests': (0x424, '_kernel_list_tests'), 'do_post': (0x428, '_kernel_do_post')}
    for off, target in sites.values():
        tcg.layout.branch(data, boot+off, tcg.pins.BODIES[target][0])
    require(struct.unpack_from('<I', data, boot+0x41c)[0] == (0x52800000 | 49 << 5) and
            data[mark+0x78:mark+0x78+68] == bytes.fromhex(
                '177418d5 df3f03d5 082038d5 1f0116eb e1000054 35421bd5 df3f03d5 7fc60071 21010054 '
                '5f2003d5 ffffff17 5f2003d5 ffffff17 7fc60071 61000054 5f2003d5 ffffff17'),
            'terminal branch or restore drift')
    return {k: hex(boot+off) for k, (off, _) in sites.items()}


def verify():
    prior = baseline()
    require(tcg.cal.private(DIR) and all((DIR/k).resolve(strict=True) == DIR/k and
            (DIR/k).stat().st_nlink == 1 and sha(DIR/k) == h for k, h in PHOTOS.items()), 'camera input changed')
    raw = (DIR/'display.bmp').read_bytes()
    require(struct.unpack_from('<ii', raw, 18) == (4032, -3024), 'bitmap size')
    packet = decode(bmp(raw))
    require(all(sha(tcg.layout.fileset(w)) == tcg.IMAGE for w in tcg.FIELDS) and
            prior[menu.previous.PAYLOAD+menu.previous.STEM] == tcg.IMAGE, 'field fileset drift')
    return {'scope': 'One Surface HEIC. Terminal stage after machine_lockdown. No sampled PC or device boot claim.',
            'manual_entry_seen': menu.TITLE, 'menu_args_from_receipt': menu.ARGS, 'photos': PHOTOS,
            'measurement_sha256': sha(ROOT/'tools/denali_hint_live.py'),
            'decoder_sha256': sha(ROOT/'tools/denali_interval_photo.py'), 'usb_evidence_sha256': USB,
            'receipt_sha256': RECEIPT, 'fileset_sha256': tcg.IMAGE,
            'glyph_radii': [0, 1, 2], 'projection_radii': [0, 2, 4], 'byte_radii': [0, 2, 5],
            'record': packet, 'static_bl_kc_offsets': boundaries(tcg.layout.fileset(tcg.FIELD).read_bytes()),
            'machine_lockdown_returned': True, 's049_visible': True, 's049_restore_observed': False,
            'prior_s130_fault_pc_known': False, 'post_observed': False, 'matching_observed': False, 'install_ready': False}


if __name__ == '__main__':
    require(os.geteuid() and len(sys.argv) == 1, 'fixed local capture only')
    record(OUTPUT, verify())
