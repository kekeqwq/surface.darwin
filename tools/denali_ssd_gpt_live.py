"""Two Surface photos, separate firmware and kernel results. No external device access."""
import binascii
import json
import struct
import sys
from dataclasses import asdict
from statistics import median

import denali_ssd_file as trial
import denali_root_loop_photo as photo
from denali_protection_evidence import record
from denali_ssd_file import receipt, usb
from r0 import require, sha
from sources import ROOT

SSD = ROOT/'build/ssd-photo-WRuxItnT/source.HEIC'
XNU = ROOT/'build/ssd-photo-S41mCXKo'
OUTPUT = trial.OBSERVATION
LOOP = ROOT/'evidence/denali-root-loop-live.json'
H1 = '8a8d086f17ee2030fbe25441b4b95eaac20f9c9294fae077ca6e6f18130c0972'
H2 = 'ed2a3e0947558cca0e271f3bfb03b7b2c1e4be62232f4fe494dcb261ab2e0981'
BMP = '94262e4ca0457eae7b8b5c74c486b64c3c14eea736d174583dd29096b5fde304'

# IMG_0297 only. Reflected light near the first byte. Green/purple delimiters,
# first and last cell of each octet and four tags measured at camera resolution.
w = photo.wire
BAND = w.Band(((342,1186),(2174,1184),(3855,1180)),
    (((369,1185),(601,1184)),((671,1184),(901,1182)),((966,1182),(1202,1182)),
     ((1266,1182),(1499,1184)),((1596,1184),(1823,1184)),((1886,1184),(2111,1184)),
     ((2174,1184),(2397,1183)),((2460,1182),(2683,1181)),((2779,1180),(3003,1179)),
     ((3068,1178),(3284,1178)),((3345,1178),(3560,1180)),((3616,1180),(3826,1180))),
    ((3892,1180),(3917,1180),(3941,1180),(3966,1180)))


def release():
    raw = receipt.WORK/'usb-readback.json'
    require(sha(receipt.OUTPUT) == trial.PRIOR and sha(raw) == trial.RAW, 'unrelated release')
    files = json.loads(raw.read_bytes())['read_only_remount_sha256']
    require(len(files) == 156 and all(files[k] == v for k,v in
            json.loads(receipt.OUTPUT.read_bytes())['overlay_sha256'].items()), 'other media')
    return {'usb_evidence_sha256': trial.PRIOR, 'usb_readback_sha256': trial.RAW,
            'menu_sha256': files[usb.ACTIVE]}


def verify():
    require(SSD.is_file() and not SSD.is_symlink() and sha(SSD) == H1, 'different SSD01 source')
    return release() | {'source_sha256': H1, 'method': 'IMG_0296 manual transcription of the UEFI result page',
            'ticket':'SSD01 READ PASS', 'pci':'0006:01:00.0', 'id':'144d:a80b', 'namespace':1,
            'sectors':2000409264, 'sector_bytes':512, 'read_only_flag':0, 'reads':int('0A',16),
            'matching_sizes':1, 'sectors_per_pass':67, 'passes':2, 'primary_backup_match':True,
            'geometry_match':True, 'esp_inclusive':[2048,1822719], 'p2_inclusive':[1822720,2000408575],
            'table_crc32':'af746724', 'writes':0, 'native_io_verified':False, 'install_ready':False}


def root():
    require(sha(XNU/'source.HEIC') == H2 and sha(XNU/'display.bmp') == BMP, 'different kernel source')
    sample = w.bmp((XNU/'display.bmp').read_bytes())
    words, phase = w.row(sample,BAND.anchors,0)
    require(phase == 15 and all(w.row(sample,BAND.anchors,r) == (words,phase) for r in (2,4)), 'bad phase or row')
    for r in (0,2,5):
        payload = bytearray()
        for (x,y),(u,v) in BAND.octets:
            byte = 0
            for i in range(8):
                area = w.photo.window(sample,round(x+(u-x)*i/7),round(y+(v-y)*i/7),r)
                delta = median(b0-r0 for r0,_,b0 in area)
                require(abs(delta) >= 90 and median(g for _,g,_ in area)>100, 'ambiguous bit')
                byte |= int(delta>0)<<i
            payload.append(byte)
        require(all(g>160 and g-a>=75 and g-b>=60 for t in BAND.tags
                    for a,g,b in w.photo.window(sample,*t,r)), 'incomplete tags')
        require(payload == struct.pack('<III',*words) and
                binascii.crc_hqx(payload[:8]+payload[10:],65535) == int.from_bytes(payload[8:10],'little'),
                'projection or CRC differs')
    message = photo.pixels.packet(words)
    require(message['step']==140 and message['phase']==phase, 'different visual label or phase')
    slots = photo.SLOTS[message['step']]
    for x, color in zip((194,238,282), slots, strict=True):
        require({photo.classify(c) for c in w.photo.window(sample,x,1230,5)} == {color}, 'root slot mismatch')
    lower = photo.frame.lower(sample,photo.frame.lower_grid(sample,BAND))
    require(lower == {'lower_42_to_49':['white']*8,'lower_126_to_135':['green']*10,
                      'return_tiles':['cyan']*8,'extra_centers':['green']*2}, 'other lower row')
    return release() | {'source_sha256': H2, 'bitmap_sha256': BMP,
            'method':'IMG_0297 manual title and glyph, projected and bytewise reads, CRC and lower row',
            'manual_title':trial.first.parent.bundle.TITLE, 'glyph':'S140', 'observation':message,
            'words':[f'{n:08x}' for n in words], 'crc16': f'{words[-1]&65535:04x}',
            'grid':asdict(BAND), 'lower':lower | {'root_slots':slots}, 'root_work_loop_created':True,
            'stop_before':'root registerService', 'native_io_verified':False, 'install_ready':False}


if __name__ == '__main__':
    require(len(sys.argv)==1, 'fixed photo pair only')
    record(OUTPUT,verify())
    record(LOOP,root())
