"""Bind IMG_0302 and the post-EBS NVMe register read to the actual SSD04 menu."""
import json
from pathlib import Path

import denali_ssd_xnu_photo as photo
import denali_ssd_xnu_receipt as receipt
from denali_protection_evidence import record
from denali_ssd_xnu_receipt import WORK, bundle, usb
from r0 import require, sha
from sources import ROOT

OUTPUT=ROOT/'evidence/denali-ssd-xnu-live.json'
USB='9da08c20d655b16a3c26be842b80b1d636571498bc61808cbf2cefaad22e380f'
RAW='2c183da80587028a94142c30a47c39f23dc91515f0fff92f6cf4076bf723b027'
SOURCE=ROOT/'build/ssd-photo-0nYG7v4S'
HEIC='7d06c8f2f4ad5dbbb9c732aa977a345c51ee159c4bfa3ac1027d2e05d72bd351'
BMP='99ccc061611369006618de73b3e73b9b25b70f4d8d5482b1c12632ac48c914ca'


def observed():
    require(sha(receipt.OUTPUT)==USB and sha(WORK/'usb-readback.json')==RAW and
            sha(WORK/'verified.json')==receipt.deploy.MANIFEST and
            sha(SOURCE/'source.HEIC')==HEIC and SOURCE.resolve()==SOURCE, 'wrong deployment or photo')
    files=json.loads((WORK/'usb-readback.json').read_bytes())['read_only_remount_sha256']
    pins=json.loads(receipt.OUTPUT.read_bytes())
    require(len(files)==168 and all(files[k]==v for k,v in pins['overlay_sha256'].items()) and
            pins['manual_entries'][0]==bundle.TITLE and pins['ejected'], 'other menu')
    frame=photo.inspect((SOURCE/'display.bmp').read_bytes())
    data=frame['observation']
    require(frame['bitmap_sha256']==BMP and data['step']==159 and
            data['words']==['d30c1133','00460001','ff9fd76b'], 'different S159 result')
    return {'scope':'Denali. Single-CPU 26C5035r field diagnostic after ExitBootServices.',
            'usb_evidence_sha256':USB,'usb_readback_sha256':RAW,'menu_sha256':files[usb.ACTIVE],
            'bundle_sha256':receipt.deploy.MANIFEST,'photo_sha256':HEIC,'manual_title':bundle.TITLE,
            'manual_glyph':'S159','decoder_sha256':sha(Path(photo.__file__)),'frame':frame,
            'endpoint':'0006:01:00.0','id':'144d:a80b','bar0_host':'0x70300000',
            'xnu_nvme_register_access_verified':True, 'ownership_transfer_verified':False,
            'dma_verified':False, 'nvme_commands':0, 'media_write':False,
            'native_media_read_verified':False,'native_media_write_verified':False,
            'disk_erased':False,'install_ready':False}


if __name__=='__main__':
    record(OUTPUT, observed())
