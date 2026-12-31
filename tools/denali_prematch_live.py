"""Replay IMG_0292 against the two local pre-match builds, prior frame and the archived USB transaction."""
import json
import os
import sys

import denali_oblique_photo as photo
import denali_prematch_bundle as bundle
import denali_prematch_receipt as receipt
import denali_prematch_usb as deploy
from denali_protection_evidence import record
from r0 import require, sha
from sources import ROOT

DIR = ROOT/'build/prematch-photo-xItCiZAp'
OUTPUT = ROOT/'evidence/denali-prematch-live.json'
PHOTOS = {'source.HEIC': 'd1e5c4aaae11a29fdc4d52e141fe728ecedc44ebb3bd4c823c320be72c6d3c95',
          'display.bmp': '68c1e6df9d81b0e14bb0e5b803db93f1bb2547bac0e6561556ddbc5577e62ad0'}
USB = 'f16baf948b857edf523dd49279e4fc334b059385f837e7bfe3cf03be7112045b'
RECEIPT = '46715f96e9be2ee17d70c7545d3df52f43ea62e20da6979ee9effe7c8aeda625'
TITLE = 'Denali XNU pre-match - terminal test'


def decode(raw):
    # No expected word, release, stage or photo digest is passed into the geometry or decoding.
    result = photo.inspect(raw)
    glyphs, packet, tiles = (result[k] for k in ('glyphs', 'observation', 'lower'))
    require(result['shape'] == [4032, 3024] and result['bitmap_sha256'] == PHOTOS['display.bmp'] and
            glyphs['label'] == 'S137' and packet['step'] == 137 and packet['phase'] == 15 and
            packet['words'] == ['d2bb0201', '00000000', 'ff89bb94'] and packet['crc16'] == 'bb94' and
            tiles['extra_centers'] == ['green', 'green'], 'different frame')
    return packet | tiles | {'label': glyphs['label'], 'glyphs': json.loads(json.dumps(glyphs)),
                             'words': [int(k, 16) for k in packet['words']], 'crc16': int(packet['crc16'], 16),
                             'tag_rgb': result['tag_rgb'], 'extra_xy': [list(p) for p in result['lower_grid']['extra']]}


def verify():
    require(os.geteuid() and bundle.tcg.cal.private(DIR) and all((DIR/k).resolve(strict=True) == DIR/k and
            (DIR/k).stat().st_nlink == 1 and sha(DIR/k) == h for k, h in PHOTOS.items()), 'wrong camera files')
    observation = decode((DIR/'display.bmp').read_bytes())
    work = deploy.WORK
    require(sha(receipt.OUTPUT) == USB and sha(work/'usb-readback.json') == RECEIPT and
            sha(deploy.live.OUTPUT) == deploy.LIVE and sha(deploy.CANDIDATE) == deploy.PIN and
            sha(work/'verified.json') == deploy.MANIFEST, 'incorrect field lineage')
    doc = json.loads(receipt.OUTPUT.read_bytes())
    before = json.loads(deploy.live.OUTPUT.read_bytes())
    manifest = json.loads((work/'verified.json').read_bytes())
    inventory = json.loads((work/'usb-readback.json').read_bytes())['read_only_remount_sha256']
    boundary = bundle.linked.verify()
    release = manifest['files']
    require(TITLE == doc['manual_entry'] == bundle.TITLE and doc['args'] == 'window-auto=0' and
            doc['receipt_sha256'] == RECEIPT and doc['prior_live_sha256'] == deploy.LIVE and
            doc['candidate_sha256'] == deploy.PIN and doc['ejected'] and len(inventory) == 146 and
            all(inventory[k] == v for k, v in release.items()) and doc['overlay_sha256'] == release and
            release[bundle.PAYLOAD+bundle.STEM] == bundle.tcg.IMAGE == boundary['field'] and
            release[bundle.PAYLOAD+bundle.DRIVER] == bundle.EFI and boundary == manifest['layout'] and
            boundary['stop']['terminal_stage'] == 137 and before['record']['label'] == 'S049' and
            before['fileset_sha256'] != boundary['field'] and before['manual_entry_seen'] != TITLE and
            before['record']['words'][:2] == observation['words'][:2], 'different build or receipt')
    return {'scope': 'IMG_0292. Title checked visually on the complete original. Static code boundaries are not a PC trace.',
            'photos': PHOTOS, 'manual_entry_seen': TITLE, 'menu_args_from_receipt': doc['args'],
            'inputs': {'tools/denali_'+k+'.py': sha(ROOT/'tools'/('denali_'+k+'.py')) for k in (
                'prematch_live', 'oblique_photo', 'frame_photo', 'wire_photo', 'interval_photo',
                'prematch_layout', 'prematch_receipt', 'prematch_usb')},
            'usb_evidence_sha256': USB, 'receipt_sha256': RECEIPT, 'fileset_sha256': boundary['field'],
            'prior_observation_sha256': deploy.LIVE, 'record': observation, 'static_boundaries': boundary['stop'],
            'glyphs': 'Original fixed-pitch reader rejected. Affine fit uses S and band geometry, three radii, exact glyphs.',
            'machine_lockdown_returned': True, 's049_observer_returned': True,
            'post_wrappers_returned': True, 'post_test_execution_known': False,
            'zalloc_iokit_lockdown_returned': True, 'stop_before_StartIOKitMatching': True,
            's137_observer_return_observed': False, 'matching_observed': False, 'irq_delivery_proven': False,
            'bsd_observed': False, 'userspace_observed': False, 'install_ready': False}


if __name__ == '__main__':
    require(len(sys.argv) == 1, 'one original and its matching local release only')
    record(OUTPUT, verify())
