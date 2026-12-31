"""Fixed protection-split frame. Authenticate the prior release, measure this camera frame independently."""
import json
import os
import struct
import sys

import denali_interval_photo as photo
import denali_protection_receipt as receipt
import denali_protection_usb as release
from denali_ec0_photo import bmp
from denali_protection_bundle import TITLE, tcg
from r0 import require, sha
from sources import ROOT

DIR = ROOT/'build/protection-photo-Jxzg1tab'
PHOTOS = {'source.jpg': '7b9951b1499dc84d972dd7ba5cc8481c934179375a4934001050ceb1141f9ef4',
          'display.bmp': '5aa4699929934e7d1da0d9c3fd7f716276254c14cd41d51e807a517bb0eff2fc'}
USB = '7fcc55cbe846627037cfcf6d07e3ad9304a236c19ca035fc40c789d0a9bdc25d'
RECEIPT = 'e7f68609e9f7fcdd3abf6b9212918b6472c1e432ab8a759d4dde081fce81fcfa'
GEOMETRY = photo.Measurement(
    glyphs=((80, 1132), (112, 1131), (145, 1131), (177, 1130)), pitch=(5.38, 5.55),
    anchors=((252, 1131), (2059, 1118), (3721, 1103)),
    octets=(((285, 1131), (511, 1129)), ((574, 1128), (801, 1126)), ((867, 1125), (1096, 1124)),
            ((1160, 1123), (1390, 1122)), ((1488, 1121), (1711, 1120)), ((1775, 1119), (1996, 1118)),
            ((2059, 1118), (2279, 1116)), ((2341, 1115), (2560, 1114)), ((2656, 1113), (2874, 1111)),
            ((2938, 1110), (3155, 1108)), ((3215, 1108), (3427, 1106)), ((3487, 1106), (3692, 1104))),
    tags=((3758, 1103), (3782, 1103), (3807, 1103), (3831, 1103)),
    milestones=((264, 1171), (349, 1171), (436, 1170), (521, 1169), (607, 1169), (693, 1168), (779, 1167), (865, 1167)),
    progress=((938, 1166), (961, 1166), (983, 1166), (1004, 1165), (1026, 1165),
              (1047, 1165), (1069, 1165), (1090, 1164), (1112, 1164), (1133, 1164)),
    returns=((2819, 1151), (2902, 1151), (2986, 1150), (3070, 1149), (3152, 1149), (3234, 1148), (3315, 1147), (3394, 1147)))


def decode(pixel):
    def sample(x, y):
        if 59 <= x <= 199 and 1105 <= y <= 1155:
            x += round((y-1131)*0.06)
        return pixel(x, y)

    packet = photo.decode(sample, GEOMETRY)
    require(photo.status(sample, GEOMETRY, 2) == packet['label'] and packet['return_tiles'] == ['cyan']*8,
            'unconfirmed characters or return tiles')
    return packet


def baseline():
    require(sha(receipt.OUTPUT) == USB and sha(release.WORK/'usb-readback.json') == RECEIPT and
            json.loads(receipt.OUTPUT.read_bytes()) == receipt.verify(), 'unverified previous deployment')
    candidate = json.loads(release.CANDIDATE.read_bytes())
    require(all(sha(ROOT/p) == digest for p, digest in candidate['inputs'].items()) and
            sha(release.TCG) == candidate['tcg_sha256'], 'different release sources or guests')
    return json.loads((release.WORK/'usb-readback.json').read_bytes())['read_only_remount_sha256']


def boundaries(data):
    start, size, _ = tcg.pins.BODIES[tcg.FINALIZE]
    ordered = ('s130.return', 'prelink.return', 's131.return', 'plkdata.return', 's132.return')
    sites = {name: start+tcg.RETURNS[name][1]-4 for name in ordered}
    require(list(sites.values()) == [p for p in range(sites['s130.return'], sites['s132.return']+4, 4)
            if struct.unpack_from('<I', data, p)[0] >> 26 == 37] and sites['s132.return'] < start+size,
            'changed finalizer')
    for key, pos in sites.items():
        target = tcg.RETURNS[key][2]
        tcg.layout.branch(data, pos, tcg.pins.BODIES[target][0])
        if target == tcg.MARK:
            require(struct.unpack_from('<I', data, pos-4)[0] == 0x52800000 | int(key[1:4]) << 5,
                    'wrong marker argument')
    outer = tcg.layout.segments(data, 0, 12)
    inner = tcg.layout.segments(data, 0x198000, 2)
    pre, n = outer['__PRELINK_TEXT']
    text, m = inner['__TEXT']
    require(pre < text < text+m < pre+n, 'no nested text')
    return {'bl_kc_offsets': {k.removesuffix('.return'): hex(v) for k, v in sites.items()},
            'prelink_text': [hex(pre), hex(pre+n)], 'inner_text': [hex(text), hex(text+m)]}


def verify():
    baseline()
    require(tcg.cal.private(DIR) and all((DIR/k).resolve(strict=True) == DIR/k and
            (DIR/k).stat().st_nlink == 1 and sha(DIR/k) == h for k, h in PHOTOS.items()), 'different camera input')
    raw = (DIR/'display.bmp').read_bytes()
    require(struct.unpack_from('<ii', raw, 18) == (4032, -3024), 'other bitmap dimensions')
    packet = decode(bmp(raw))
    require(packet['step'] == 130 and packet['kind'] == 'interval' and
            packet['words'] == [0xd2bb0201, 0, 0xff82676e], 'not this observation')
    require(all(sha(tcg.layout.fileset(w)) == tcg.IMAGE for w in tcg.FIELDS), 'field fileset drift')
    return {'scope': 'One 4032x3024 Surface photo of protection split. The visible stage is not a sampled fault PC.',
            'manual_entry_seen': TITLE, 'loader_text_seen': 'XNU PROTECTION', 'command_line_seen': 'window-auto=0',
            'photos': PHOTOS, 'measurement_sha256': sha(ROOT/'tools/denali_protection_live.py'),
            'decoder_sha256': sha(ROOT/'tools/denali_interval_photo.py'), 'candidate_sha256': release.PIN,
            'usb_evidence_sha256': USB, 'receipt_sha256': RECEIPT, 'fileset_sha256': tcg.IMAGE,
            'glyph_radii': [0, 1, 2], 'projection_radii': [0, 2, 4], 'byte_radii': [0, 2, 5],
            'record': packet, 'static_only': boundaries(tcg.layout.fileset(tcg.FIELD).read_bytes()),
            's130_return_confirmed': False, 'prelink_return_confirmed': False, 's131_visible': False,
            's049_visible': False, 'fault_pc_known': False, 'install_ready': False}


if __name__ == '__main__':
    require(os.geteuid() and len(sys.argv) == 1, 'fixed local capture only')
    print(json.dumps(verify(), indent=2))
