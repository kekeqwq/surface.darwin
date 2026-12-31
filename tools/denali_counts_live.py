"""Replay one Surface cache-counts photograph and its release. No device discovery or image repair."""
import contextlib
import hashlib
import json
import os
import shutil
import struct
import sys
from statistics import median

import denali_counts as counts
import denali_counts_pins as pins
import denali_counts_usb as field
from denali_ec0_photo import bmp
from denali_method_live import font
from denali_return_live import window
from r0 import require, sha
from sources import ROOT

DIR = ROOT/'build/cache-counts-photo-vo5ul41i'
PHOTOS = {'source.jpg': '48f72517e3876f75dc64a182253aad2ed0008de4062d1ba2855dcce1d18b4d1a',
          'display.bmp': '6eb1bb5b572e0b8cae5be47e066ec26069e9457b203c1bbecb509034f299b918'}
USB = '85a1bb1db459f45953f03684db0f2189d343189d6ffb868c0e9438d12aca6d55'
RECEIPT = '69b475fbb5ab2d3c06cc517fbf0af878de55a5f2a80f748ae686e75a61bfd257'
LINKS = ('a132d2db23baf46b0a8319e03b90df5e049b4c0edde264631020dcd103a150ab',
         '857e517cca9f6b7639225791d9e7af2600e6e94481166e8390e38af61a91d8d3')
CENTERS = ((114, 909), (145, 909), (175, 909), (206, 909))
PITCH = (5.1, 5.2)
ANCHORS = ((278, 910), (1991, 910), (3641, 914))
# First and last cell centers of each byte, independently measured on the full-size bitmap.
BYTES = ((308, 522, 910), (582, 798, 909), (860, 1074, 909), (1134, 1349, 909),
         (1440, 1655, 910), (1716, 1930, 910), (1991, 2205, 910), (2267, 2481, 911),
         (2573, 2787, 912), (2849, 3062, 912), (3123, 3337, 913), (3398, 3610, 914))
TAGS = (3677, 3703, 3728, 3754)
EARLY = (286, 368, 449, 531, 612, 694, 775, 857)
CYAN = (2733, 2814, 2895, 2977, 3058, 3139, 3221, 3302)


def label(sample, radius):
    require(type(radius) is int and 0 <= radius <= 2, 'status window too wide')
    table = font()
    text = ''
    for x, y in CENTERS:
        glyph = []
        for j in range(-3, 4):
            row = 0
            for i in range(-2, 3):
                pixels = window(sample, round(x+PITCH[0]*i), round(y+PITCH[1]*j), radius)
                value = median(map(min, pixels))
                require(value <= 170 or value >= 195, 'ambiguous status stroke')
                row = (row << 1) | int(value >= 195)
            glyph.append(row)
        require(tuple(glyph) in table, 'unknown status glyph')
        text += table[tuple(glyph)]
    return text


def by_byte(sample, radius):
    """Separate geometry, color statistic and bitwise CRC; no expected packet as an input."""
    require(type(radius) is int and 0 <= radius <= 5, 'byte window too wide')
    raw = bytearray()
    for start, end, y in BYTES:
        byte = 0
        for i in range(8):
            pixels = window(sample, round(start+(end-start)*i/7), y, radius)
            delta = median(b-r for r, _, b in pixels)
            require(abs(delta) > 110 and median(g for _, g, _ in pixels) > 100, 'ambiguous byte cell')
            byte |= int(delta > 0) << i
        raw.append(byte)
    crc = 0xffff
    for byte in raw[:8]+raw[10:]:
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ (0x1021 if crc & 0x8000 else 0)) & 65535
    require(crc == int.from_bytes(raw[8:10], 'little'), 'bytewise CRC mismatch')
    phase = 0
    for i, x in enumerate(TAGS):
        r, g, b = (median(channel) for channel in zip(*window(sample, x, 914, radius), strict=True))
        require(abs(g-r) > 80 and max(r, g)-b > 70, 'ambiguous edge tag')
        phase |= int(g > r) << i
    return list(struct.unpack('<III', raw)), phase


def lower(sample):
    """Only classify the sampled patch, not execution at a dark tile or an error number."""
    tiles = []
    for x in EARLY:
        area = window(sample, x, 950, 6)
        if all(min(rgb) > 180 for rgb in area):
            tiles.append('white')
        else:
            require(all(max(rgb) < 105 for rgb in area), 'ambiguous lower milestone')
            tiles.append('dark')
    for x in CYAN:
        require(all(min(g, b)-r > 140 and g > 150 for r, g, b in window(sample, x, 950, 6)),
                'missing cyan return tile')
    return tiles


def decode(sample):
    labels = [label(sample, radius) for radius in (0, 1, 2)]
    require(len(set(labels)) == 1, 'status sample widths disagree')
    status = labels[0]
    packet = counts.decode(sample, ANCHORS, status)
    require(packet['kind'] == 'counts' and packet['label_matches'], 'other packet or stale label')
    for radius in (0, 2, 5):
        require(by_byte(sample, radius) == (packet['words'], packet['phase']), 'independent samples disagree')
    tiles = lower(sample)
    require(tiles == ['white' if step <= packet['step'] else 'dark' for step in range(42, 50)],
            'milestones disagree with upper readout')
    return packet | {'label': status, 'crc16': packet['words'][2] & 65535, 'lower_42_to_49': tiles,
                     'cyan_tiles': len(CYAN), 'tag_rgb': [list(sample(x, 914)) for x in TAGS]}


def check_interval(data):
    """The narrow filtered call list in the release manifest isn't the complete interval."""
    first, size, digest = pins.BODIES['_kernel_bootstrap_thread']
    require(hashlib.sha256(data[first:first+size]).hexdigest() == digest, 'other bootstrap thread')
    # Decode all direct calls between the two marks, not just the original PC filter subset.
    start, end = 0x5263db4, 0x5263dec
    require(first < start < end < first+size and struct.unpack_from('<I', data, start-4)[0] == 0x52800600 and
            struct.unpack_from('<I', data, end-4)[0] == 0x52800620, 'different status arguments')
    calls = []
    for site in range(start, end+4, 4):
        word, = struct.unpack_from('<I', data, site)
        if word >> 26 == 0x25:
            calls.append((site, site+(((word & 0x3ffffff) ^ 0x2000000)-0x2000000)*4))
    mark = pins.BODIES['_denali_startup_mark'][0]
    require(calls == [(start, mark), (0x5263db8, 0x4f6e360), (0x5263dc4, 0x49c1714),
                      (0x5263dd4, 0x49c1720), (0x5263de0, 0x4eaedd8),
                      (0x5263de4, pins.BODIES['_machine_lockdown'][0]), (end, mark)], 'call-site drift')
    require(hashlib.sha256(data[0x4f6e360:0x4f6e46c]).hexdigest() ==
            '16c383a6472dd62c6e6863bb309c0bde4327732fd693aff67951400004436fc3', 'other mbuf tag initializer')
    return [[hex(a), hex(b)] for a, b in calls]


def release():
    doc = ROOT/'evidence/denali-cache-counts-usb.json'
    require(sha(doc) == USB, 'wrong USB evidence')
    staged = json.loads(doc.read_bytes())
    candidate = ROOT/staged['candidate']
    require(sha(candidate) == staged['candidate_sha256'] and staged['receipt_sha256'] == RECEIPT and
            staged['manual_entry'] == field.bundle.TITLE, 'other release')
    source = json.loads(candidate.read_bytes())
    require(all(sha(ROOT/name) == pin for name, pin in source['inputs'].items()), 'release dependency drift')
    # Offline build, early VM and control replays are not part of the photo observation.
    with contextlib.redirect_stdout(sys.stderr):
        work, overlay, old, new = field.inputs()
    receipt = work/'usb-readback.json'
    usb = field.usb
    require(sha(receipt) == RECEIPT and new == staged['overlay_sha256'] == source['manifest']['files'] and
            source['manifest_sha256'] == field.MANIFEST, 'wrong version or overlay')
    r = json.loads(receipt.read_bytes())
    local = ROOT/r['local_rollback']
    final = old | new | {usb.CACHE_COUNTS.backup: old[usb.ACTIVE]}
    require(local.resolve(strict=True) == local and local.parent.parent == work and sha(local) == old[usb.ACTIVE] and
            len(old) == 120 and len(final) == 125 and r == {'before_sha256': old, 'read_only_remount_sha256': final,
            **staged['receipt_fields']} and r['volume_uuid'] == usb.UUID and r['whole_bytes'] == usb.SIZE and
            r['ejected'] is True and r['internal_media_modified'] is r['hardware_execution'] is False, 'wrong readback')
    observer = field.bundle.tcg.OBSERVER
    tc = counts.field.OBJ/'bsd/DEVELOPMENT/kern_trustcache.o'
    require(sha(tc) == counts.live.TRUST_OBJECT, 'different counter owner')
    for dest, pin in zip(field.bundle.layout.FIELD_PAIR, LINKS, strict=True):
        base = dest/counts.PROFILE
        link = base/'link.filelist'
        members = link.read_text().splitlines()
        require(sha(link) == pin and sha(base/'return.o') == observer and
                all(members.count(str(p)) == 1 for p in (tc, base/'startup.o', base/'arm_init.o', base/'return.o',
                    counts.field.OLD/'machine_routines.o', counts.field.OLD/'arm_vm_init.o')), 'wrong linked units')
        text = (base/'mach.development.map').read_text(errors='replace')
        require(text.count('0xFFFFFFF00792A360\t0x0000010C\t[727] _mbuf_tag_init\n') == 1 and
                text.count('0xFFFFFFF00786ADD8\t0x00000078\t[643] _kernel_debug_string_early\n') == 1,
                'intermediate call target drift')
    stem = field.bundle.PAYLOAD+field.bundle.STEM
    return {'receipt_sha256': RECEIPT, 'fileset_sha256': new[stem], 'stock_trustcache_sha256': new[stem+'.trustcache'],
            'runtime_object_sha256': sha(tc), 'observer_sha256': observer,
            'static_call_sites_and_targets_kc_relative': check_interval((overlay/stem).read_bytes())}


def verify():
    require(os.geteuid() and shutil.disk_usage(ROOT).free > 12 << 30 and field.bundle.tcg.cal.private(DIR),
            'non-root, private capture and 12 GiB free required')
    require(all((DIR/f).resolve(strict=True) == DIR/f and (DIR/f).stat().st_mode & 0o777 == 0o600 and
                sha(DIR/f) == pin for f, pin in PHOTOS.items()), 'photograph drift')
    raw = (DIR/'display.bmp').read_bytes()
    require(struct.unpack_from('<ii', raw, 18) == (4032, -3024), 'expected full-resolution top-down capture')
    observation = decode(bmp(raw))
    require(observation['label'] == 'S048', 'unexpected photographed milestone')
    return observation | {'photos': PHOTOS} | release()


if __name__ == '__main__':
    os.umask(0o077)
    print(json.dumps(verify(), indent=2))
