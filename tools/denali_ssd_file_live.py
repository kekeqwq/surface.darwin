"""Surface SSD02 and SSD03 observed independently of the CPU map kernel. No inference of power removal."""
import json
import sys
from pathlib import Path

import denali_match_map_photo as photo
import denali_ssd_file_receipt as receipt
from denali_protection_evidence import record
from denali_ssd_file_receipt import WORK,bundle,usb
from r0 import require,sha
from sources import ROOT

OUTPUT=ROOT/'evidence/denali-ssd-file-live.json'
CPU=ROOT/'evidence/denali-match-map-live.json'
USB='1278da2158c7c514d440dd6a61e7c9d38ac958cf695eab5bb21f85f1670f5609'
RAW='0f4c51331af36e24a2e7ffa9d8a7e7c69c104928e108a3066190278fc31967e6'
IMAGES={
    '0298':('5my8jQzv','11d8b39041f4fee0615356ecc6cec30688efc9fec15cfe9f426360df9db5113b'),
    '0299':('ft2jmqxm','7a4ff556e624b4b641d70efa6d7b8cfafb31b55b653876f55e7b797ecbaa7471'),
    '0301':('kMNzMyvH','753875a17626e84ca8959d9609125a0dd524c064d8edf95a07f08ea33bc75ca7')}


def camera(name):
    folder,pin=IMAGES[name]
    path=ROOT/'build'/('ssd-photo-'+folder)
    require(sha(path/'source.HEIC')==pin and path.resolve()==path,'wrong camera image')
    return path,pin


def binding():
    raw=WORK/'usb-readback.json'
    require(sha(receipt.OUTPUT)==USB and sha(raw)==RAW and sha(WORK/'verified.json')==receipt.deploy.MANIFEST,
            'other deployed release')
    info=json.loads((WORK/'verified.json').read_bytes())
    files=json.loads(raw.read_bytes())['read_only_remount_sha256']
    require(len(files)==163 and all(files[k]==v for k,v in info['files'].items()) and
            info['table_crc32']=='af746724' and info['filename']=='DNA4C75E.BIN' and info['seed']=='75b22f11'
            and info['bytes']==65536 and info['cpu_manifest']==bundle.CPU_MANIFEST,'unrelated trial')
    return {'usb_evidence_sha256':USB,'usb_readback_sha256':RAW,
            'menu_sha256':files[usb.ACTIVE],'bundle_sha256':receipt.deploy.MANIFEST}


def verify():
    first,second=[camera(s)[1] for s in ('0298','0299')]
    require(sha(bundle.OBSERVATION)==bundle.HARDWARE,'other SSD01 result')
    return binding() | {'method':'Transcribed two distinct UEFI result pages. Shutdown is not attested by a photo.',
            'prior_ssd01_sha256':bundle.HARDWARE,'controller':'0006:01:00.0','id':'144d:a80b','nsid':1,
            'sectors':2000409264,'sector_size':512,'primary_backup_match':True,'table_crc32':'af746724',
            'esp':[2048,1822719],'p2':[1822720,2000408575],'file':'DNA4C75E.BIN','bytes':65536,
            'create':{'photo_sha256':first,'ticket':'SSD02 NEW + FLUSH + REOPEN PASS',
                      'new_file':True,'file_flush':True,'device_flush':True,'reopen_match':True},
            'read':{'photo_sha256':second,'ticket':'SSD03 READ PASS','bytes_and_eof_match':True,'writes':0,
                    'fat_chain_match':True,'matched_sectors':128,'first_disk_lba':'0x00080080',
                    'mcfg_segment':6,'base':'0x70000000','buses':[0,1],
                    'bar0_host':'0x70300000','bar0_bus':'0x70300000','bar0_size':'0x4000'},
            'power_cycle_independently_verified':False,'native_xnu_storage_verified':False,
            'system_partition_changed_by_trial':False,'install_ready':False}


def mapped():
    path,pin=camera('0301')
    frame=photo.inspect((path/'display.bmp').read_bytes())
    require(frame['bitmap_sha256']=='ea282bfcc5d7df5052b2b40f91e1e8ab56ddeed5d0cf9bd1ba88e592b4212586' and
            frame['observation']['step']==146 and frame['lit']==[138,140,141,142,143,144,146,149],
            'different CPU map result')
    return binding() | {'photo_sha256':pin,'manual_title':bundle.next_cpu.TITLE,'manual_glyph':'S146',
            'decoder_sha256':sha(Path(photo.__file__)),'frame':frame,'root_registration_returned':True,
            'armcpu_mapgic_returned_true':True,'irq_delivery_verified':False,'bsd_reached':False,
            'native_xnu_storage_verified':False, 'install_ready':False}


if __name__=='__main__':
    require(len(sys.argv)==1,'fixed photos only')
    record(OUTPUT,verify())
    record(CPU,mapped())
