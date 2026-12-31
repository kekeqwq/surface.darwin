"""Recheck IMG_0290 and the locally archived text-hint release. Never opens a volume."""
import json
import os
import struct
import sys
from statistics import median

import denali_frame_photo as frame
import denali_hint_live as earlier
import denali_prematch_bundle as successor
import denali_text_hint_bundle as menu
import denali_text_hint_receipt as receipt
import denali_text_hint_usb as release
from denali_protection_evidence import record
from r0 import require, sha
from sources import ROOT

DIR = ROOT/'build/text-photo-YxQGdBjq'
OUTPUT = ROOT/'evidence/denali-text-hint-live.json'
PHOTOS = {'source.HEIC': '5e7f4f2e407682a3a0ef5a5693344df3fe951c2a71b0f687c211c8e9f728504d',
          'display.bmp': '9971b9f43332459073b3694dc9c5d61b60b1f8c9dee7ad93755f04f87873f9ab'}
TITLE = 'Denali XNU text hint - terminal test'
USB, RECEIPT = successor.USB, successor.RECEIPT
# Two independent grids from the visible strokes on this frame. No position
# changes or checksum-based recovery during replay. All 140 bits must match.
GRIDS = (((80.6, 981, 5.13, 5.32, .137, -.04), (0, 1), 172, 193),
         ((81.5, 981, 5.05, 5.30, .155, -.05), (0, 1, 2), 162, 187))


def read_label(pixel):
    tables, observations, font = [], [], frame.photo.font()
    for (x, y, dx, dy, shear, slope), radii, black, white in GRIDS:
        for radius in radii:
            values = []
            for n in range(4):
                for j in range(-3, 4):
                    for i in range(-2, 3):
                        u = round(x+(i+n*6)*dx+shear*dy*j)
                        v = round(y+dy*j+(i+n*6)*dx*slope)
                        patch = frame.photo.window(pixel, u, v, radius)
                        values.append(median(map(min, patch)))
            require(all(v <= black or v >= white for v in values), 'uncertain gray cell')
            rows = tuple(sum((int(values[m+k] >= white) << (4-k)) for k in range(5)) for m in range(0, 140, 5))
            tables.append(rows)
            observations.append([max(v for v in values if v <= black), min(v for v in values if v >= white)])
    require(len(set(tables)) == 1 and all(tables[0][i:i+7] in font for i in range(0, 28, 7)),
            'independent grids disagree or unknown glyph')
    return ''.join(font[tables[0][i:i+7]] for i in range(0, 28, 7)), observations


def decode(raw):
    require(struct.unpack_from('<ii', raw, 18) == (4032, -3024), 'not the full camera bitmap')
    pixel = frame.wire.bmp(raw)
    label, levels = read_label(pixel)
    band = frame.wire.locate(pixel, 4032, 3024)
    grid = frame.lower_grid(pixel, band)
    tiles = frame.lower(pixel, grid)
    packet = frame.wire.read(pixel, band)
    frame.crosscheck(packet, {'label': label}, tiles)
    require(packet['step'] == 49 and packet['phase'] == 15 and
            packet['words'] == ['d2bb0201', '00000000', 'ff312c30'] and packet['crc16'] == '2c30' and
            tiles['extra_centers'] == ['unlit']*2, 'unexpected marker or status')
    return packet | tiles | {'label': label, 'glyph_dark_max_light_min': levels,
                             'words': [int(k, 16) for k in packet['words']], 'crc16': int(packet['crc16'], 16),
                             'tag_rgb': [list(pixel(*p)) for p in band.tags]}


def verify():
    tcg = menu.tcg
    require(os.geteuid() and menu.prior.cal.private(DIR) and all((DIR/k).resolve(strict=True) == DIR/k and
            (DIR/k).stat().st_nlink == 1 and sha(DIR/k) == h for k, h in PHOTOS.items()), 'wrong camera files')
    observation = decode((DIR/'display.bmp').read_bytes())
    before = successor.baseline()
    doc = json.loads(receipt.OUTPUT.read_bytes())
    require(sha(release.WORK/'usb-readback.json') == RECEIPT and
            TITLE == menu.TITLE == doc['manual_entry'] and doc['args'] == 'window-auto=0' and
            before[menu.PAYLOAD+menu.STEM] == tcg.IMAGE and before[menu.PAYLOAD+menu.DRIVER] == menu.EFI and
            sha(earlier.OUTPUT) == menu.LIVE and all(sha(tcg.layout.fileset(d)) == tcg.IMAGE for d in tcg.FIELDS),
            'wrong fileset, predecessor or menu')
    data = tcg.layout.fileset(tcg.FIELD).read_bytes()
    require(data[tcg.CODE:tcg.CODE+4] == bytes.fromhex('26008052') and
            earlier.boundaries(data) == json.loads(earlier.OUTPUT.read_bytes())['static_bl_kc_offsets'],
            'changed local hint request or other stop')
    return {'scope': 'IMG_0290. Menu title read separately from the full photo. No inference from the older S049.',
            'photos': PHOTOS, 'manual_entry_seen': TITLE, 'menu_args_from_receipt': doc['args'],
            'inputs': {'tools/denali_'+n+'.py': sha(ROOT/'tools'/('denali_'+n+'.py')) for n in (
                'text_hint_live', 'frame_photo', 'wire_photo', 'interval_photo', 'hint_live', 'text_hint_receipt')},
            'usb_evidence_sha256': USB, 'receipt_sha256': RECEIPT, 'fileset_sha256': tcg.IMAGE,
            'prior_observation_sha256': menu.LIVE, 'record': observation,
            'glyphs': 'Automatic grid rejected. Two fixed grids sampled at radii 0,1 and 0,1,2. Exact font only.',
            'machine_lockdown_returned': True, 's049_visible': True, 's049_restore_observed': False,
            'prior_s130_fault_pc_known': False, 'field_page_tables_read': False, 'post_observed': False,
            'matching_observed': False, 'install_ready': False}


if __name__ == '__main__':
    require(len(sys.argv) == 1, 'one fixed prior observation only')
    record(OUTPUT, verify())
