"""Record SSD06's two successful admin completions and the unspecified NS1 geometry mismatch."""
import json
from pathlib import Path

import denali_ssd_nvme_receipt as receipt
from denali_ssd_nvme_receipt import WORK, bundle, usb
from denali_protection_evidence import record
from r0 import require, sha
from sources import ROOT

OUTPUT=ROOT/'evidence/denali-ssd-nvm-live.json'
USB='f8506a823552fba13c8ffb9b055e5b35a647dbd7d5a60e434a35c8ceec08703d'
RAW='31a7130194444f08e365c70d3e3acbea2204ae2b27416f4e5e649dc20e7ee265'
PHOTO=ROOT/'build/ssd-photo-hJWOiJhi/source.HEIC'
HEIC='6e37acfe5f8e38cc80a4213af1962bb2e9c5f8408d8bd3dbed29668ef27a0820'


def observed():
    require(sha(receipt.OUTPUT)==USB and sha(WORK/'usb-readback.json')==RAW and
            sha(WORK/'verified.json')==receipt.deploy.MANIFEST and sha(PHOTO)==HEIC,
            'different deployment or camera input')
    files=json.loads((WORK/'usb-readback.json').read_bytes())['read_only_remount_sha256']
    require(len(files)==172 and all(files[k]==v for k,v in json.loads(
        receipt.OUTPUT.read_bytes())['overlay_sha256'].items()),'other menu')
    return {'method':'IMG_0304 manual transcription. Numbers printed by the observer are hexadecimal.',
            'usb_evidence_sha256':USB,'usb_readback_sha256':RAW,'menu_sha256':files[usb.ACTIVE],
            'bundle_sha256':receipt.deploy.MANIFEST,'photo_sha256':HEIC,
            'prior_live_sha256':bundle.HARDWARE,'ticket':'SSD06 STOP 11 SC 0000 NS1 GEOMETRY IO 0000000000000000',
            'controller':'0006:01:00.0','pci_id':'144d:a80b','nsid':1,'gpt_crc32':'af746724',
            'test_file':'DNA4C75E.BIN','first_lba':'0x80080','verified_file_sectors':128,
            'iort':{'segment':6,'coherent':True,'address_bits':40,'maps':1,
                    'requester':'0100','destination_type':4,'sid':'00060100',
                    'smmuv3':'0x15400000','flags':1,'model':0},
            'bridge_command':7,'endpoint_command':6,'bar0_host':'0x70300000',
            'cap':'000000303c0301ff','vs':'00010400','aqa':'00010001','cc':'00460001','csts':'00000001',
            'distinct_aligned_queues':True,'pci_attributes':'0000c600','common_buffer_bytes':65536,
            'common_buffer_identity':True,'common_buffer_below_4g':True,'mapping_released':True,
            'transfer_page_identity':{'host_32bit':True,'read':True,'write':True,'released':True},
            'pass_thru':{'attributes':15,'alignment':8,'version':'00010100'},
            'identify_controller':{'vid':'144d','mdts':5,'sq_cq':'4466','nn':1,'vwc':'05'},
            'identify_namespace':{'status':0,'completion':0,'bytes':4096,'geometry_verified':False,
                                  'failed_field':'not printed by SSD06'},
            'protocol_commands_submitted_by_probe':2,'pass_thru_reads':0,'nvme_pass_thru_verified':False,
            'post_ebs_dma_verified':False,'native_media_read_verified':False,
            'media_write':False,'install_ready':False}


if __name__=='__main__':
    record(OUTPUT,observed())
