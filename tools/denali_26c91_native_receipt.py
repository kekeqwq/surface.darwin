"""Bind the deployed SSD menu to its readback and backup without opening any disk."""
import json
import sys
from pathlib import Path

import denali_26c91_native_usb as deploy
import denali_26c91_native_readback as finish
from denali_protection_evidence import record
from denali_26c91_native_usb import SWITCH, WORK, bundle, usb
from r0 import require, sha
from sources import ROOT

OUTPUT = ROOT/'evidence/denali-ssd-r91-usb.json'


def verify():
    before, new = deploy.inputs()
    attachment, = WORK.glob('attachment-*.json')
    receipt = WORK/'usb-readback.json'
    log = WORK/'deploy.log'
    backup, = WORK.glob('ssd-r91-usb-prior-*/'+Path(SWITCH.backup).name)
    require(all(p.resolve(strict=True) == p and p.stat().st_nlink == 1 for p in (attachment, receipt, log, backup)),
            'redirected receipt')
    saved = json.loads(receipt.read_bytes())
    conn = json.loads(attachment.read_bytes())
    prior = deploy.predecessor()
    ids = [conn['entry'], *conn['media_ids'], conn['interface']]
    require(len(set(ids)) == 4 and conn['session'] != prior['session'] and
            not set(ids).intersection([prior['entry'], *prior['media_ids'], prior['interface']]) and
            attachment.name == f"attachment-{conn['session']}.json" and
            conn['media'] == [saved['disk_at_deployment'], saved['partition_at_deployment']], 'wrong attachment')
    whole, part = conn['media']
    after = saved['read_only_remount_sha256']
    active=deploy.active_files(before)
    expected=before|new|{SWITCH.backup:before[usb.ACTIVE]}
    require(saved['prior_receipt_sha256_by_path']==before and saved['preflight_sha256']==active and
            len(before)==183 and len(after)==15 and len(expected)==saved['inventoried_paths']==188 and
            after==active|new|{SWITCH.backup:before[usb.ACTIVE]} and len(new)==5 and
            saved['expected_all_sha256']==expected and len(expected.keys()-after.keys())==173 and
            new[usb.ACTIVE]!=before[usb.ACTIVE] and SWITCH.pending not in expected and
            ROOT/saved['local_rollback']==backup and sha(backup)==before[usb.ACTIVE] and
            saved['volume_uuid']==usb.UUID and saved['whole_bytes']==usb.SIZE and saved['ejected'] is True and
            saved['internal_media_modified'] is saved['hardware_execution'] is False,'receipt or rollback')
    require(sha(log)==finish.LOG and sha(attachment)==finish.CONN and
            'mds_stores' in log.read_text() and 'unexpected diskutil refusal' in log.read_text(),
            'other staging attempt')
    readback=WORK/'readback.log'
    lines=readback.read_text().splitlines()
    expected_lines=['Same SSD09 session. Verified stage and backup. No changes.',
        f'Volume {usb.VOLUME} on {part} unmounted',f'Volume {usb.VOLUME} on {part} mounted',
        'Checking 188 paths and the 15 active, fallback and rollback digests read-only.',
        f'Disk {whole} ejected','SSD09 safely ejected. 188 paths checked, 15 files read back.']
    require(lines==expected_lines,'unrecognized deployment log')
    return {'scope':'SanDisk only. SSD09 is a manual, post-EBS XNU file exercise. No hardware execution from this step.',
            'manifest_sha256':deploy.MANIFEST,'menu_sha256':after[usb.ACTIVE],
            'field_efi_sha256':new[bundle.PAYLOAD+bundle.DRIVER],'kernel_sha256':bundle.IMAGE,
            'version':'27.3.1','build':'26C91','verified_xnu_bodies':len(bundle.NAMES),
            'native_source_sha256':sha(bundle.driver.BODY),'efi_guard_sha256':sha(bundle.GUARD),
            'native_builder_sha256':sha(Path(bundle.driver.__file__)),'field_builder_sha256':sha(Path(bundle.__file__)),
            'target_success':'S198','target_refusal':'S199',
            'planned_mutation':'NS1 file DNA4C75E.BIN only, 4 KiB LBA 0x80080..0x80087, FUA, flush, check, restore, flush and reread',
            'prior_live_sha256':bundle.HARDWARE,'prior_usb_sha256':bundle.live.USB,
            'prior_receipt_sha256':bundle.live.RAW,'deployment_tool_sha256':sha(Path(deploy.__file__)),
            'receipt_sha256':sha(receipt),'deployment_log_sha256':sha(log),
            'readback_tool_sha256':sha(Path(finish.__file__)),'readback_log_sha256':sha(readback),
            'initial_unmount':'Indexing service busy. No rewrite. Same connection, normal unmount on retry.',
            'attachment':{'attachment_sha256':sha(attachment),'new_session':True,'new_interface_and_media':True,
                          'same_serial_vendor_product_and_topology':True,'same_pinned_port':True,
                          'forced_unmount':False,'usb_reset':False},
            'preflight_paths':len(before),'preflight_hashed_files':len(active),
            'read_only_remount_files':len(after),'read_only_remount_paths':len(expected),
            'inactive_paths_with_prior_digests_only':173,
            'rollback':SWITCH.backup,'rollback_sha256':sha(backup),'overlay_sha256':new,
            'manual_entries':json.loads((WORK/'verified.json').read_bytes())['manual_entries'],
            'default':'cpu-features','timeout':-1,'ejected':True,'internal_media_modified':False,
            'disk_erase':False,'hardware_execution':False,'install_ready':False}


if __name__=='__main__':
    require(len(sys.argv)==1,'fixed transaction only')
    record(OUTPUT,verify())
