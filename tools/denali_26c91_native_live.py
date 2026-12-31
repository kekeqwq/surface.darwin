"""Bind IMG_0308 and the post-EBS native NVMe transaction to the actual SSD09 menu."""
import json
from pathlib import Path

import denali_26c91_native_photo as photo
import denali_26c91_native_receipt as receipt
from denali_protection_evidence import record
from denali_26c91_native_receipt import WORK, bundle, usb
from r0 import require, sha
from sources import ROOT

OUTPUT=ROOT/'evidence/denali-ssd-r91-live.json'
USB='99154ad00fc106214f6e8f4a2af295cd7f2fd44027faa5f84a3808a301468b14'
RAW='f081281faf76712840de1038818d07c9208ef104a942ad987f993b4ce0fa1260'
SOURCE=ROOT/'build/ssd-photo-BgYvcyFg'
HEIC='4ff7c6aa1dec6d51737e966f473ab42b763dcdd528a09c80d5351206e2078c9e'
BMP='9e7ede135c05c44c3b6163c3ea9af9df8f4545a471a6dbbb3b089ffa543388ee'


def observed():
    require(sha(receipt.OUTPUT)==USB and sha(WORK/'usb-readback.json')==RAW and
            sha(WORK/'verified.json')==receipt.deploy.MANIFEST and
            sha(SOURCE/'source.HEIC')==HEIC and SOURCE.resolve()==SOURCE, 'wrong deployment or photo')
    files=json.loads((WORK/'usb-readback.json').read_bytes())['read_only_remount_sha256']
    pins=json.loads(receipt.OUTPUT.read_bytes())
    require(len(files)==15 and all(files[k]==v for k,v in pins['overlay_sha256'].items()) and
            pins['manual_entries'][0]==bundle.TITLE and pins['ejected'] and
            pins['kernel_sha256']==files[bundle.PAYLOAD+bundle.STEM]==bundle.IMAGE, 'other menu')
    frame=photo.inspect((SOURCE/'display.bmp').read_bytes())
    data=frame['observation']
    require(frame['bitmap_sha256']==BMP and data['step']==198 and
            data['words']==['d31f005a','af746724','ffc61864'] and
            data['native']['completed_commands']==90 and data['native']['progress_bits']==31 and
            data['native']['bridge_restored'] and data['native']['controller_stopped'],'different S198 result')
    return {'scope':'Denali. Single-CPU 26C91 field diagnostic after ExitBootServices.',
            'usb_evidence_sha256':USB,'usb_readback_sha256':RAW,'menu_sha256':files[usb.ACTIVE],
            'bundle_sha256':receipt.deploy.MANIFEST,'photo_sha256':HEIC,'manual_title':bundle.TITLE,
            'source':'IMG_0308', 'version':'27.3.1','build':'26C91','kernel_sha256':pins['kernel_sha256'],
            'manual_efi_markers':['orange','green'],'exit_boot_services_verified':True,
            'manual_glyph':'S198','decoder_sha256':sha(Path(photo.__file__)),'frame':frame,
            'endpoint':'0006:01:00.0','id':'144d:a80b','bar0_host':'0x70300000',
            'xnu_nvme_register_access_verified':True, 'ownership_transfer_verified':True,
            'dma_verified':True, 'nvme_commands':90, 'media_write':True,
            'native_media_read_verified':True,'native_media_write_verified':True,
            'namespace':1,'sector_bytes':512,'table_crc32':'af746724',
            'existing_test_file':'DNA4C75E.BIN','test_bytes':4096,
            'trial_and_restore_lba_inclusive':['0x80080','0x80087'],
            'verified_restore_bytes':65536,'cold_read_after_restore_verified':False,
            'disk_erased':False,'install_ready':False,'apfs_mounted':False,'login_reached':False}


if __name__=='__main__':
    record(OUTPUT, observed())
