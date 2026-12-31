"""Record SSD05's firmware mode refusal before the first protocol command."""
import json
from pathlib import Path

import denali_ssd_dma_receipt as receipt
from denali_ssd_dma_receipt import WORK, bundle, usb
from denali_protection_evidence import record
from r0 import require, sha
from sources import ROOT

OUTPUT=ROOT/'evidence/denali-ssd-dma-live.json'
USB='cf096b8645a6266edda148e35f004bfe778e87c9496e2728efd269090f678ed4'
RAW='6908c1fdedfa36a0e0a7d02e6197cde267d3e8c28cec60a130684468efdd7b86'
PHOTO=ROOT/'build/ssd-photo-hTZTbu0e/source.HEIC'
HEIC='fd669e8b52cdf56a1abdf4cc4a66c6a6111a4ab2e5d387993cac02e381acb9f1'


def observed():
    require(sha(receipt.OUTPUT)==USB and sha(WORK/'usb-readback.json')==RAW and
            sha(WORK/'verified.json')==receipt.deploy.MANIFEST and sha(PHOTO)==HEIC,
            'different deployment or camera input')
    files=json.loads((WORK/'usb-readback.json').read_bytes())['read_only_remount_sha256']
    require(len(files)==170 and all(files[k]==v for k,v in json.loads(
        receipt.OUTPUT.read_bytes())['overlay_sha256'].items()),'other menu')
    return {'method':'IMG_0303 manual transcription. Numbers printed by the observer are hexadecimal.',
            'usb_evidence_sha256':USB,'usb_readback_sha256':RAW,'menu_sha256':files[usb.ACTIVE],
            'bundle_sha256':receipt.deploy.MANIFEST,'photo_sha256':HEIC,
            'prior_live_sha256':bundle.HARDWARE,'ticket':'SSD05 STOP 04 SC 0000 NVM MODE IO 0000000000000000',
            'controller':'0006:01:00.0','pci_id':'144d:a80b','nsid':1,'gpt_crc32':'af746724',
            'test_file':'DNA4C75E.BIN','first_lba':'0x80080','verified_file_sectors':128,
            'iort':{'segment':6,'coherent':True,'address_bits':40,'maps':1,
                    'requester':'0100','destination_type':4},
            'bridge_command':7,'endpoint_command':6,'bar0_host':'0x70300000',
            'cap':'000000303c0301ff','vs':'00010400','aqa':'00010001','cc':'00460001','csts':'00000001',
            'distinct_aligned_queues':True,'pci_attributes':'0000c600','common_buffer_bytes':65536,
            'common_buffer_identity':True,'common_buffer_below_4g':True,'mapping_released':True,
            'mode_fields_observed':False,'mode_rejection':'mode pointer, method, flags or alignment',
            'protocol_commands_submitted_by_probe':0,'nvme_pass_thru_verified':False,
            'post_ebs_dma_verified':False,'native_media_read_verified':False,
            'media_write':False,'install_ready':False}


if __name__=='__main__':
    record(OUTPUT,observed())
