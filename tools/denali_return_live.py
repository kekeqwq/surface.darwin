"""Replay the S046 Surface photo, prior USB readback and runtime guards. Never discover devices."""
import contextlib
import json
import os
import re
import shutil
import struct
import sys
import tempfile
from pathlib import Path
from statistics import median

import denali_ec0_photo as photo
import denali_method_live as previous
import denali_return as gen
import denali_return_record as record
import denali_return_usb as field
from r0 import require, sha
from sources import ROOT

DIR = ROOT/'build/return-code-photo-N0k0GDuG'
PHOTOS = {'source.jpg': '651d344e3b025c2953fb8a6e8a38f4ed46a861811e1ac0769bf0b09827a78fcd',
          'display.bmp': '00de499b7deed0850d2396923582c08113b6257493900adbd71012c76c1aef5b'}
RECEIPT = '2ee04147a9509d048a1c3126f0ec94ed253e76ae9c881f16744cb2968637f1f0'
USB = 'fbe435bcce4fb4c7738b122cbf35282140a1144f419ccc62e02c6c4ab0a88871'
CENTERS = ((58, 1132), (89, 1133), (120, 1133), (151, 1133))
ANCHORS = ((223, 1134), (2001, 1147), (3791, 1161))
# Centers of first/last bit per byte, measured independently of the three-point projection.
BYTES = ((255, 471, 1134), (535, 754, 1136), (818, 1039, 1138), (1102, 1326, 1141),
         (1421, 1646, 1143), (1710, 1937, 1146), (2001, 2231, 1148), (2295, 2525, 1150),
         (2625, 2856, 1153), (2923, 3155, 1155), (3221, 3456, 1157), (3524, 3757, 1160))
TAGS = (3833, 3861, 3889, 3917)
CYAN = (2797, 2885, 2974, 3062, 3151, 3240, 3329, 3419)
TRUST_SOURCE = '999e056b1091a7193c4c4bc1174e055d9c7df978bc6381d35a1b39582f0924ce'
TRUST_RECIPE = '88876c1735e088a5a7e3428448062e13241892285fbd96e467ca13535119e93e'
TRUST_OBJECT = 'aed7e720aba9901ea8ca4d2470bfbc9c78a3cb1c99bd399550d8f0a3a5f661a3'
LINKS = ('68ef52ee1a83f64b848ba49d57801745b31071a10f893ad5080ba257f91db987',
         '4b3462dbb11ae5007b19cde6d1726dbe316faf8a2724daecbbca490c33a83516')


def window(sample, x, y, radius):
    span = range(-radius, radius+1)
    return [sample(x+i, y+j) for j in span for i in span]


def label(sample, radius):
    # Strokes here are about five pixels across. A five-by-five window spans adjacent strokes.
    require(radius in (0, 1), 'too wide for the photographed glyphs')
    table = previous.font()
    letters = ''
    for x, y in CENTERS:
        glyph = []
        for j in range(-3, 4):
            line = 0
            for i in range(-2, 3):
                level = median(map(min, window(sample, round(x+5.2*i), round(y+5.4*j), radius)))
                require(level <= 175 or level >= 190, 'uncertain status stroke')
                line = (line << 1) | int(level >= 190)
            glyph.append(line)
        require(tuple(glyph) in table, 'unrecognized status glyph')
        letters += table[tuple(glyph)]
    return letters


def by_byte(sample, radius):
    raw = bytearray()
    for left, right, y in BYTES:
        value = 0
        for i in range(8):
            pixels = window(sample, round(left+(right-left)*i/7), y, radius)
            delta = median(b-r for r, _, b in pixels)
            require(abs(delta) > 110 and median(p[1] for p in pixels) > 100, 'uncertain byte cell')
            value |= int(delta > 0) << i
        raw.append(value)
    # The wire CRC occupies bytes 8..9, not the end of the third little-endian word.
    crc = 0xffff
    for octet in raw[:8]+raw[10:]:
        crc ^= octet << 8
        for _ in range(8):
            crc = ((crc << 1) ^ (0x1021 if crc & 0x8000 else 0)) & 0xffff
    require(crc == int.from_bytes(raw[8:10], 'little'), 'bytewise CRC mismatch')
    phase = 0
    for i, x in enumerate(TAGS):
        red, green, blue = (median(v) for v in zip(*window(sample, x, 1162, radius), strict=True))
        require(abs(red-green) > 80 and max(red, green)-blue > 70, 'ambiguous right edge')
        phase |= int(green > red) << i
    return list(struct.unpack('<III', raw)), phase


def decode(sample):
    status = label(sample, 0)
    require(status == label(sample, 1), 'inconsistent status sampling')
    packet = record.decode(sample, ANCHORS, status)
    require(packet['label_matches'] and status == 'S046', 'not the final S046 bank')
    for radius in (0, 2, 5):
        require(by_byte(sample, radius) == (packet['words'], packet['phase']), 'independent cell samples disagree')
    for x in CYAN:
        pixels = window(sample, x, round(1177+0.0078*(x-220)), 4)
        require(all(min(g, b)-r > 120 for r, g, b in pixels), 'missing cyan load-return tile')
    require(all(min(rgb) > 180 for rgb in window(sample, 564, 1180, 4)), 'missing lower S046 tile')
    require(packet['load_requests'] == packet['load_returns'] == 255, 'lower tiles contradict return masks')
    return packet | {'label': status, 'crc16': packet['words'][2] & 65535, 'cyan_tiles': len(CYAN),
                     'tag_rgb': [list(sample(x, 1162)) for x in TAGS]}


def runtime():
    """Recompile the unchanged linked object, restoring its original cached path spelling."""
    obj = gen.field.OBJ/'bsd/DEVELOPMENT/kern_trustcache.o'
    recipe = obj.with_suffix('.o.json')
    src = gen.field.TREE/'.cache/xnu-work/bsd/kern/kern_trustcache.c'
    require(sha(src) == TRUST_SOURCE and sha(recipe) == TRUST_RECIPE and sha(obj) == TRUST_OBJECT,
            'wrong trust runtime sources or recipe')
    old, now = gen.field.entry.OLD, str(gen.field.OUT.parent)+'/'
    rec = json.loads(recipe.read_text().replace(old, now).strip().rstrip(','))
    argv = rec['arguments']
    require(rec['directory'] == str(obj.parent) and argv[2:6] == [str(src), '-o', obj.name, '-c'] and
            not any(s.startswith('-M') for s in argv), 'unexpected trust build inputs')
    with tempfile.TemporaryDirectory(prefix='verify-runtime-', dir=ROOT/'build') as tmp:
        work = Path(tmp)
        env = dict(gen.field.runtime.environment(), ZERO_AR_DATE='1')
        argv[4] = str(work/obj.name)
        argv.append('-ffile-prefix-map='+now+'='+old)
        gen.execute(work, 'stock', argv, obj.parent, env)
        require((work/obj.name).read_bytes() == obj.read_bytes(), 'compiled runtime differs from the linked object')
        argv[4:6] = [str(work/'configuration.i'), '-E']
        gen.execute(work, 'configuration', argv, obj.parent, env)
        pre = (work/'configuration.i').read_text()
    body = pre.split('trust_cache_runtime_init(void)\n{')[1].split('\n}')[0]
    require(body.count('(panic)(') == 3 and 'if (img4if == ((void*)0))' in body and 'if (amfi == ((void*)0))' in body
            and 'amfi->TrustCache.version < 2' in body and 'trustCacheInitializeRuntime(' in body and
            'return;' not in body, 'different runtime checks')
    return obj


def verify():
    require(os.geteuid() and shutil.disk_usage(ROOT).free > 12 << 30, 'non-root and 12 GiB free required')
    require(all(sha(DIR/name) == pin for name, pin in PHOTOS.items()), 'photograph drift')
    result = decode(photo.bmp((DIR/'display.bmp').read_bytes()))
    # The separately qualified C2 controls log their own simulated sequence; it is not a field trace.
    with contextlib.redirect_stdout(sys.stderr):
        work, _, old, new = field.inputs()
    b, usb = field.bundle, field.usb
    receipt = work/'usb-readback.json'
    require(sha(receipt) == RECEIPT and sha(ROOT/'evidence/denali-return-code-usb.json') == USB, 'other USB release')
    r = json.loads(receipt.read_bytes())
    backup = ROOT/r['local_rollback']
    expected = old | new | {usb.RETURN_CODE.backup: old[usb.ACTIVE]}
    require(backup.resolve(strict=True) == backup and backup.parent.parent == work and sha(backup) == old[usb.ACTIVE]
            and len(old) == 115 and len(expected) == 120 and r['before_sha256'] == old and
            r['read_only_remount_sha256'] == expected and r['ejected'] is True and
            r['hardware_execution'] is r['internal_media_modified'] is False and
            r['volume_uuid'] == usb.UUID and r['whole_bytes'] == usb.SIZE, 'wrong backup or readback')
    obj = runtime()
    bootstrap = gen.field.OLD/'bootstrap.cpp'
    require(sha(bootstrap) == 'e5bd08a963e93189cb7f0dce0b049c20bc41ee67d24058dcaa26a4299a013508', 'wrong load order')
    ids = re.findall(r'"(com\.apple\.[^"]+)"', bootstrap.read_text().split('observed_ids[] = {')[1].split('};')[0])
    require(len(ids) == 8 and len(set(ids)) == 8, 'security extension marker table')
    for build, pin in zip(b.BUILDS, LINKS, strict=True):
        base = ROOT/'build'/build/gen.PROFILE
        link = base/'link.filelist'
        members = link.read_text().splitlines()
        require(sha(link) == pin and all(members.count(str(f)) == 1 for f in
                (base/'startup.o', base/'OSKext.cpo', base/'arm_init.o', base/'return.o', gen.BASE/'interface.o',
                 gen.BASE/'image4_v2.o', bootstrap.with_suffix('.cpo'), obj)), 'unrelated image or observer')
    return result | {'photos': PHOTOS, 'receipt_sha256': RECEIPT, 'fileset_sha256': new[b.PAYLOAD+b.STEM],
                     'stock_trustcache_sha256': new[b.PAYLOAD+b.STEM+'.trustcache'], 'load_ids_lsb_first': ids,
                     'runtime_rebuild_sha256': sha(obj), 'individual_load_results': None,
                     'static_cache_modules_loaded': None, 'observed_amfi_register_call': False}


if __name__ == '__main__':
    os.umask(0o077)
    print(json.dumps(verify(), indent=2))
