"""SSD07a and SSD07b are different sessions in one menu. Attribute only the printed observations."""
import json

import denali_26c91_receipt as receipt
from denali_26c91_receipt import WORK, bundle, usb
from denali_protection_evidence import record
from r0 import require,sha
from sources import ROOT

OUTPUT=ROOT/'evidence/denali-ssd-c91-live.json'
USB='caf8de88dec253e2dab73a95ce75b0309b1977ad73356307eee18c0bfb699225'
RAW='3585550d2be167a331593029301fa505bae31113fa58629883d845cece3c5dc9'
A=ROOT/'build/ssd-photo-DuF0fUnG/source.HEIC'
B=ROOT/'build/ssd-photo-wUyEu7N9/source.HEIC'
HEIC_A='22d224225b745fccc56c75aef8defe391d3804b40ac38854ae41f2d1aef382a0'
HEIC_B='7b291a662137c95c04b908c57ccdff8d90e5e4fc818835cc9e77c8d169a866f6'


def observed():
    require(sha(receipt.OUTPUT)==USB and sha(WORK/'usb-readback.json')==RAW and
            sha(WORK/'verified.json')==receipt.deploy.MANIFEST and
            sha(A)==HEIC_A and sha(B)==HEIC_B,'wrong photo or deployment')
    files=json.loads((WORK/'usb-readback.json').read_bytes())['read_only_remount_sha256']
    pins=json.loads(receipt.OUTPUT.read_bytes())
    require(len(files)==178 and all(files[k]==v for k,v in pins['overlay_sha256'].items()) and
            pins['manual_entries'][0].startswith('SSD07a') and pins['manual_entries'][1].startswith('SSD07b') and
            pins['ejected'] and 0x773bd2b0==2000409264,'other menu or device')
    base=bundle.field.gate.BASE
    require(base+bundle.field.ENTRY==0x884ba4488 and base+bundle.field.END==0x888818000 and
            bundle.field.HEAD==0xe888000,'wrong 26C91 firmware geometry')
    return {'method':'Manual transcription of two separate photographs, paired with the deployment digests.',
            'usb_evidence_sha256':USB,'usb_readback_sha256':RAW,'menu_sha256':files[usb.ACTIVE],
            'bundle_sha256':receipt.deploy.MANIFEST,'prior_live_sha256':bundle.HARDWARE,
            'uefi':{'source':'IMG_0305','photo_sha256':HEIC_A,'ticket':'SSD07a PASS UEFI NVMe NO WRITES',
                    'controller':'0006:01:00.0','pci_id':'144d:a80b','nsid':1,
                    'sectors':2000409264,'sector_bytes':512,'gpt_crc32':'af746724',
                    'sid':'00060100','smmuv3':'0x15400000','coherent':True,'address_bits':40,
                    'cap':'000000303c0301ff','vs':'00010400','cc':'00460001','csts':'00000001',
                    'bridge_command':7,'endpoint_command':6,'common_buffer_identity':True,
                    'transfer_page_identity':{'read':True,'write':True,'released':True},
                    'identify':{'nsze':'773bd2b0','ncap':'773bd2b0','nsfeat':'10','nlbaf':'01','flbas':'10',
                                'dps':'00','active_index':0,'metadata_bytes':0,'ds':9,'mdts':5,'vwc':'05'},
                    'file':'DNA4C75E.BIN','first_lba':'0x80080','pattern_matched':True,
                    'read_count':16,'bytes_per_read':4096,'bytes_verified':65536,
                    'prior_rejection_explained':'FLBAS placement bit set with zero metadata.'},
            'field':{'source':'IMG_0306','photo_sha256':HEIC_B,'header':'SSD07 26C91 XNU REGISTERS',
                     'last_visible':'XNU ENTRY ARMED','args':'0x888818000','entry':'0x884ba4488',
                     'head':'0xe888000','s_code_visible':False,'exit_boot_services_verified':False,
                     'kernel_entry_verified':False,'stop_pc_known':False},
            'static_finding':{'previous_boot_args_offset':'0x8804000','actual_boot_args_offset':'0x8814000',
                              'previous_used':'0x8878000','required_used':'0x8888000',
                              'previous_last_l3_pages':124,'required_last_l3_pages':140,
                              'scope':'Mismatch would stop first-CPU assembly if reached. Photo has no PC.'},
            'post_ebs_dma_verified':False,'native_media_read_verified':False,'native_media_write_verified':False,
            'media_write':False,'installed':False,'install_ready':False}


if __name__=='__main__':
    record(OUTPUT,observed())
