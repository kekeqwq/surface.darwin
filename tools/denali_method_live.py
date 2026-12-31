"""Replay the one photographed method-fix halt and its USB handoff, without opening a device."""
import json
import re
from statistics import median

import denali_ec0_photo as photo
import denali_method_usb as field
import denali_timer_clear_active_usb as usb
from denali_method_usb import bundle
from r0 import require, sha
from sources import ROOT

DIR = ROOT/'build/method-fix-photo-JYHR26P2'
PINS = {'source.jpg': 'a06074fdeb0437e16535e9a96bb6e3cf57fe29f0897e76cac14b769b86d7bef2',
        'display.bmp': '81e6956d882abe2d0a447566e715f62ad21426acbe1db789d64b0498b64e92ba'}
RECEIPT = '9fe05dcbfbfb008a9a098008830f50f46224aaff02cab45fdb1794ac3f46d401'
FONT = '18d564dafc8d5a0843d4cb1e7f5c73a2838a37f89466b9a7ded3b64b337385d3'
CENTERS = ((93, 1276), (123, 1276), (153, 1275), (184, 1275))
TAGS = (3890, 3920, 3950, 3979)
PROFILE = bundle.field.PROFILE
REASON = ROOT/'build'/bundle.BUILDS[0]/PROFILE
BASE = ROOT/'build/denali-ec0-field-xv5ea7mt'/PROFILE


def font():
    path = ROOT/'probe/denali_status_text.h'
    require(sha(path) == FONT, 'status font drift')
    src = path.read_text().split('glyphs[][7] = {')[1].split('};')[0]
    letters = re.findall(r'\{([0-9,]+)\}', src)
    return {tuple(map(int, s.split(','))): ch for s, ch in zip(letters, '0123456789SEC', strict=True)}


def label(sample, table, w, h):
    # Four display pixels per stroke project to only about 5 photo pixels here.
    # Larger windows include adjacent strokes. Do not guess or correct a bit.
    text = ''
    for x, y in CENTERS:
        bits = []
        for j in range(-3, 4):
            row = 0
            for i in range(-2, 3):
                level = median(min(sample(x+5*i+a, round(y+5.4*j)+b))
                               for a in range(-w, w+1) for b in range(-h, h+1))
                require(level <= 160 or level >= 190, 'ambiguous white status stroke')
                row = (row << 1) | int(level >= 190)
            bits.append(row)
        require(tuple(bits) in table, 'unknown status glyph')
        text += table[tuple(bits)]
    return text


def readout(sample, radius):
    result = []
    for x in TAGS:
        span = range(-radius, radius+1)
        pixels = (sample(x+i, 1214+j) for i in span for j in span)
        r, g, b = (median(c) for c in zip(*pixels, strict=True))
        require(max(r, g)-b > 70 and abs(r-g) > 80, 'uncertain return tag')
        result.append(int(g > r))
    return result


def decode(sample):
    table = font()
    labels = [label(sample, table, w, h) for w, h in ((0, 0), (1, 0), (0, 1), (1, 1))]
    flags = [readout(sample, r) for r in (0, 2, 5)]
    require(len(set(labels)) == 1 and labels[0] == 'S111' and flags[0] == flags[1] == flags[2] and
            flags[0][0] == flags[0][3] == 1, 'not an unambiguous return observation')
    # Step 111 remaps to column 41 (last of four blue loader completions) in the lower bank.
    for x in (3555, 3648, 3741, 3834):
        r, g, b = sample(x, 1262)
        require(b-max(r, g) > 40, 'missing completion tile')
    return {'label': labels[0], 'tags_without_crc': flags[0], 'label_crc': False,
            'tag_rgb': [list(sample(x, 1214)) for x in TAGS], 'blue_loader_tiles': 4}


def check_receipt(r, old, new):
    final = old | new | {usb.METHOD_FIX.backup: old[usb.ACTIVE]}
    require(r['before_sha256'] == old and len(old) == 110 and len(final) == 115 and
            r['read_only_remount_sha256'] == final and r['ejected'] is True and
            r['hardware_execution'] is r['internal_media_modified'] is False and
            r['volume_uuid'] == usb.UUID and r['whole_bytes'] == usb.SIZE, 'USB history mismatch')
    return final


def verify():
    require(all(sha(DIR/name) == pin for name, pin in PINS.items()), 'photograph drift')
    result = decode(photo.bmp((DIR/'display.bmp').read_bytes()))
    work, overlay, old, new = field.inputs()
    receipt = work/'usb-readback.json'
    require(sha(receipt) == RECEIPT, 'other USB revision')
    r = json.loads(receipt.read_bytes())
    final = check_receipt(r, old, new)
    backup = ROOT/r['local_rollback']
    require(backup.resolve(strict=True) == backup and backup.parent.parent == work and
            sha(backup) == final[usb.METHOD_FIX.backup], 'backup drift')
    prev = bundle.PAYLOAD+bundle.reason_usb.bundle.STEM
    now = bundle.PAYLOAD+bundle.STEM
    for ext in ('', '.trustcache'):
        require(old[prev+ext] == new[now+ext] == sha(bundle.PRIOR/'overlay'/(prev+ext)), 'field image drift')
    normalized = bundle.fixed_tree((overlay/(now+'.adt')).read_bytes())
    prior = bundle.method.adt.normalized_adt((bundle.PRIOR/'overlay'/(prev+'.adt')).read_bytes())
    require(bundle.method.tree(prior) == normalized, 'more than one normalized tree change')
    loader = (bundle.PRIOR/'DarwinBoot.c').read_bytes()
    for a, b in ((b'TreeSize != 11544', b'TreeSize != 11592'), (b'TrustCacheOffset != 10296', b'TrustCacheOffset != 10344')):
        require(loader.count(a) == 1, 'wrong loader guard')
        loader = loader.replace(a, b)
    require(loader == (work/'DarwinBoot.c').read_bytes(), 'other loader change')
    linked = (REASON/'link.filelist').read_text().splitlines()
    require(sha(REASON/'link.filelist') == '731d1c3d68a662c1a0df5d7d0e15887d8cbc34fbf0a83f721630900ad1e5028a' and
            all(str(f) in linked for f in (REASON/'arm_init.o', BASE/'startup.o', bundle.field.OLD/'OSKext.cpo',
                                           BASE/'interface.o', BASE/'image4_v2.o')) and
            (ROOT/'probe/denali_status_text.h').read_bytes() in (REASON/'arm_init.c').read_bytes(), 'wrong marker lineage')
    return result | {'photos': PINS, 'receipt_sha256': RECEIPT, 'fileset_sha256': new[now],
                     'stock_trustcache_sha256': new[now+'.trustcache'], 'method_present': True,
                     'startfunc_returned': True, 'return_code': None, 'v2_observed_by_halt': bool(result['tags_without_crc'][2])}


if __name__ == '__main__':
    print(json.dumps(verify(), indent=2))
