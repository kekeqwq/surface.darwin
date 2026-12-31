"""Bind IMG_0307 and the post-EBS NVMe register read to the actual SSD08 menu."""
import json
from pathlib import Path

import denali_ssd_xnu_photo as photo
import denali_26c91_entry_receipt as receipt
from denali_protection_evidence import record
from denali_26c91_entry_receipt import WORK, bundle, usb
from r0 import require, sha
from sources import ROOT

OUTPUT=ROOT/'evidence/denali-ssd-a91-live.json'
USB='48e04e868f68f89d3aa446203762be0a330a1109ef7add090e9824df7f73dd75'
RAW='d67be73426f127b60fd56e4a15ae21ff1b8f4c18857f44c505601dbd9f871d4c'
SOURCE=ROOT/'build/ssd-photo-ZDURQoEW'
HEIC='b1b5b6e0df6a1d97e8c4f677cf2bb68f0629d96e64089be9853279247ec7e90c'
BMP='8ff44be930a7be605b161a145f62ebb4e4b3f09d849961d9068a7e9ac2b98b2a'


def observed():
    require(sha(receipt.OUTPUT)==USB and sha(WORK/'usb-readback.json')==RAW and
            sha(WORK/'verified.json')==receipt.deploy.MANIFEST and
            sha(SOURCE/'source.HEIC')==HEIC and SOURCE.resolve()==SOURCE, 'wrong deployment or photo')
    files=json.loads((WORK/'usb-readback.json').read_bytes())['read_only_remount_sha256']
    pins=json.loads(receipt.OUTPUT.read_bytes())
    require(len(files)==183 and all(files[k]==v for k,v in pins['overlay_sha256'].items()) and
            pins['manual_entries'][0]==bundle.TITLE and pins['ejected'] and
            pins['kernel_sha256']==files[bundle.PAYLOAD+bundle.STEM]==bundle.IMAGE, 'other menu')
    frame=photo.inspect((SOURCE/'display.bmp').read_bytes())
    data=frame['observation']
    require(frame['bitmap_sha256']==BMP and data['step']==159 and
            data['words']==['d30c1133','00460001','ff9fd76b'], 'different S159 result')
    return {'scope':'Denali. Single-CPU 26C91 field diagnostic after ExitBootServices.',
            'usb_evidence_sha256':USB,'usb_readback_sha256':RAW,'menu_sha256':files[usb.ACTIVE],
            'bundle_sha256':receipt.deploy.MANIFEST,'photo_sha256':HEIC,'manual_title':bundle.TITLE,
            'source':'IMG_0307', 'version':'27.3.1','build':'26C91','kernel_sha256':pins['kernel_sha256'],
            'manual_efi_markers':['orange','green'],'exit_boot_services_verified':True,
            'manual_glyph':'S159','decoder_sha256':sha(Path(photo.__file__)),'frame':frame,
            'endpoint':'0006:01:00.0','id':'144d:a80b','bar0_host':'0x70300000',
            'xnu_nvme_register_access_verified':True, 'ownership_transfer_verified':False,
            'dma_verified':False, 'nvme_commands':0, 'media_write':False,
            'native_media_read_verified':False,'native_media_write_verified':False,
            'disk_erased':False,'install_ready':False}


if __name__=='__main__':
    record(OUTPUT, observed())
