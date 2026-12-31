"""One fixed S130 photograph, measured in the original 4032x3024 coordinates. No device access."""
import json
import os
import struct
import sys

import denali_interval_layout as layout
import denali_interval_photo as photo
import denali_interval_usb as release
from denali_ec0_photo import bmp
from r0 import require, sha
from sources import ROOT

DIR = ROOT/'build/interval-photo-GpTHWbpi'
PHOTOS = {'source.jpg': 'd36fe9bd7a1e927a463e0e5f4981190539a4a1976a119ee21d0dba75432b2f6f',
          'display.bmp': '88e509292a18fe9979ab079e0a78e37fb286a5bb11e6652357bb1c919a2bbcb4'}
USB = '5b43d145b5563d2a8e7863c0fa1f3374e82429b842e2ea563d1ee21c8e90c85d'
RECEIPT = '4a8edcf42dcde3adbd0d65ba32c70d9a2c14eafd6a30871b9da11ddaa90e4934'
GEOMETRY = photo.Measurement(
    glyphs=((149, 951), (180, 951), (211, 950), (243, 950)), pitch=(5.25, 5.3),
    anchors=((315, 950), (2090, 932), (3855, 916)),
    octets=(((345, 950), (564, 948)), ((626, 947), (846, 944)), ((911, 944), (1132, 942)),
            ((1193, 941), (1417, 939)), ((1512, 938), (1736, 936)), ((1800, 935), (2025, 933)),
            ((2089, 932), (2316, 930)), ((2380, 929), (2607, 927)), ((2706, 926), (2934, 924)),
            ((3002, 924), (3230, 922)), ((3294, 921), (3526, 919)), ((3590, 918), (3820, 916))),
    tags=((3898, 916), (3925, 916), (3952, 916), (3979, 915)),
    milestones=((326, 993), (409, 992), (492, 991), (575, 990), (659, 989), (742, 989), (826, 988), (909, 987)),
    progress=((981, 986), (1002, 986), (1023, 986), (1044, 985), (1065, 985),
              (1086, 985), (1107, 985), (1128, 985), (1149, 984), (1170, 984)),
    returns=((2875, 967), (2963, 967), (3049, 966), (3136, 965), (3225, 964), (3312, 963), (3398, 962), (3486, 961)))


def decode(pixel):
    # Vertical strokes lean right by ~3 original pixels over the 37-pixel glyph height.
    # Only the 5x7 grid needs a shear. All color centers are direct photo coordinates.
    def sample(x, y):
        if 126 <= x <= 263 and 928 <= y <= 974:
            x += round((y-950)*0.08)
        return pixel(x, y)

    packet = photo.decode(sample, GEOMETRY)
    require(photo.status(sample, GEOMETRY, 2) == packet['label'] and
            packet['return_tiles'] == ['cyan']*8, 'uncertain glyph or incomplete return bank')
    return packet


def baseline():
    report = ROOT/'evidence/denali-lock-interval-usb.json'
    receipt = release.WORK/'usb-readback.json'
    require(sha(report) == USB and sha(receipt) == RECEIPT and sha(release.CANDIDATE) == release.PIN,
            'other interval deployment')
    staged, previous = json.loads(report.read_bytes()), json.loads(receipt.read_bytes())
    candidate = json.loads(release.CANDIDATE.read_bytes())
    require(staged['candidate_sha256'] == release.PIN and staged['receipt_sha256'] == RECEIPT and
            staged['manual_entry'] == release.bundle.TITLE and sha(release.WORK/'verified.json') == release.MANIFEST
            and all(sha(ROOT/k) == h for k, h in candidate['inputs'].items()), 'changed field inputs')
    files = candidate['manifest']['files']
    require(files == staged['overlay_sha256'] and previous['ejected'] and len(previous['read_only_remount_sha256']) == 130
            and previous['read_only_remount_sha256'] == release.bundle.baseline() | files |
            {release.SWITCH.backup: staged['rollback_sha256']}, 'wrong menu, payload or readback')
    release.bundle.check_files(release.WORK, files)
    return previous['read_only_remount_sha256']


def boundaries(data):
    """Read the call sites and the actual fileset ranges. These are not measured runtime arguments."""
    first, size, _ = layout.pins.BODIES[layout.FINALIZE]
    marks = layout.MARKS[layout.FINALIZE]
    expected = (layout.MARK, layout.PROTECT, layout.PROTECT, layout.MARK)
    calls = []
    for pos in range(first+marks[130]-4, first+marks[131], 4):
        word, = struct.unpack_from('<I', data, pos)
        if word >> 26 == 37:
            calls.append(pos)
    require(len(calls) == len(expected) and calls[-1] < first+size, 'changed S130 interval')
    for pos, name in zip(calls, expected, strict=True):
        layout.branch(data, pos, layout.pins.BODIES[name][0])
    for step, pos in ((130, calls[0]), (131, calls[-1])):
        require(struct.unpack_from('<I', data, pos-4)[0] == 0x52800000 | step << 5, 'unexpected status')
    outer, inner = layout.segments(data, 0, 12), layout.segments(data, 0x198000, 2)
    lo, n = outer['__DATA_CONST']
    start, length = inner['__LASTDATA_CONST']
    end = start+length
    require(not inner['__PLK_DATA_CONST'][1] and lo < start < end < lo+n and
            outer['__PRELINK_TEXT'][0]+outer['__PRELINK_TEXT'][1] == lo, 'wrong VM ranges')
    return {'call_sites_kc_relative': [hex(p) for p in calls],
            'targets': list(expected), 'prelink_half_open': [hex(outer['__PRELINK_TEXT'][0]), hex(lo)],
            'plk_data_const_half_open': [hex(end), hex(lo+n)]}


def verify():
    baseline()
    require(DIR.resolve() == DIR and DIR.stat().st_mode & 0o777 == 0o700 and
            all((DIR/p).resolve() == DIR/p and (DIR/p).stat().st_nlink == 1 and sha(DIR/p) == h
                for p, h in PHOTOS.items()), 'wrong photograph or bitmap')
    raw = (DIR/'display.bmp').read_bytes()
    require(struct.unpack_from('<ii', raw, 18) == (4032, -3024), 'wrong dimensions')
    observed = decode(bmp(raw))
    require(observed['step'] == 130 and observed['kind'] == 'interval', 'not this frame')
    for work in layout.FIELDS:
        image = layout.fileset(work)
        require(sha(image) == layout.pins.IMAGE and sha(work/layout.PROFILE/'mach.development.map') == layout.MAPS[work],
                'other field kernel')
    data = layout.fileset(layout.FIELDS[0]).read_bytes()
    layout.lifetime(layout.FIELDS[0], data)
    return {'scope': 'One 4032x3024 Denali photo. Last visible progress, not a sampled fault PC or proof of a hang.',
            'manual_entry_seen': release.bundle.TITLE, 'photos': PHOTOS, 'decoder_sha256': sha(ROOT/'tools/denali_interval_photo.py'),
            'measurement_sha256': sha(ROOT/'tools/denali_interval_live.py'), 'candidate_sha256': release.PIN,
            'usb_evidence_sha256': USB, 'receipt_sha256': RECEIPT, 'fileset_sha256': layout.pins.IMAGE,
            'glyph_radii': [0, 1, 2], 'projection_radii': [0, 2, 4], 'byte_radii': [0, 2, 5],
            'record': observed, 'static_only': boundaries(data), 's130_return_confirmed': False,
            'protection_returns_confirmed': False, 's131_visible': False, 's049_visible': False,
            'machine_lockdown_return_confirmed': False, 'fault_pc_known': False, 'install_ready': False}


if __name__ == '__main__':
    require(os.geteuid() and len(sys.argv) == 1, 'local fixed capture only')
    print(json.dumps(verify(), indent=2))
