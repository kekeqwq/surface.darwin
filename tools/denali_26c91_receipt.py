"""Bind the deployed SSD menu to its readback and backup without opening any disk."""
import json
import sys
from pathlib import Path

import denali_26c91_usb as deploy
from denali_protection_evidence import record
from denali_26c91_usb import SWITCH, WORK, bundle, usb
from r0 import require, sha
from sources import ROOT

OUTPUT = ROOT/'evidence/denali-ssd-c91-usb.json'


def verify():
    before, new = deploy.inputs()
    attachment, = WORK.glob('attachment-*.json')
    receipt = WORK/'usb-readback.json'
    log = WORK/'deploy.log'
    backup, = WORK.glob('ssd-c91-usb-prior-*/'+Path(SWITCH.backup).name)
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
    require(saved['prior_receipt_sha256_by_path'] == before and len(saved['preflight_sha256']) == 7 and
            all(before[k] == v for k,v in saved['preflight_sha256'].items()) and len(before) == 172 and len(after) == 178 and
            after == before | new | {SWITCH.backup: before[usb.ACTIVE]} and len(new) == 6 and
            sum(after[k] == v for k, v in before.items()) == 171 and
            new[usb.ACTIVE] != before[usb.ACTIVE] and SWITCH.pending not in after and
            ROOT/saved['local_rollback'] == backup and sha(backup) == before[usb.ACTIVE] and
            saved['volume_uuid'] == usb.UUID and saved['whole_bytes'] == usb.SIZE and saved['ejected'] is True and
            saved['internal_media_modified'] is saved['hardware_execution'] is False, 'bad receipt or rollback')
    remount = [f'Volume {usb.VOLUME} on {part} {action}' for action in ('unmounted', 'mounted')]
    lines = log.read_text().splitlines()
    require(lines == ['Verifying the SSD07a NS1 reader and SSD07b 26C91, prior attachment and manual XNU entry',
            'Local checks complete. Identifying fresh attachment', *remount, 'Checking prior paths and seven active boot files read-only',
            'read-only preflight: 172 paths and 7 digests, local backup verified', *remount,
            'Stage with second preflight and menu last', *remount, 'Checking 178 files on the read-only remount',
            f'Disk {whole} ejected', f'{receipt} 178 files verified'], 'unexpected transaction sequence')
    return {'scope': 'SanDisk media only. SSD07a EFI NVMe reader and SSD07b 26C91 field observer.',
            'manifest_sha256': deploy.MANIFEST, 'ssd_efi_sha256': new[bundle.PAYLOAD+bundle.GEOMETRY],
            'field_efi_sha256': new[bundle.PAYLOAD+bundle.field.DRIVER],
            'linked_evidence_sha256': bundle.field.PIN, 'kernel_sha256': bundle.field.release.IMAGE,
            'version': '27.3.1', 'build': '26C91', 'field_stop': 'S159', 'nvme_xnu_commands': False,
            'deployment_tool_sha256': sha(Path(deploy.__file__)), 'prior_live_sha256': bundle.HARDWARE,
            'prior_usb_sha256': bundle.live.USB, 'prior_receipt_sha256': bundle.live.RAW,
            'receipt_sha256': sha(receipt), 'deployment_log_sha256': sha(log),
            'attachment': {'attachment_sha256': sha(attachment), 'new_session': True, 'new_interface_and_media': True,
                           'same_serial_vendor_product_and_topology': True, 'same_pinned_port': True,
                           'forced_unmount': False, 'usb_reset': False},
            'preflight_paths': len(before), 'preflight_sha256': 7, 'read_only_remount_files': len(after), 'prior_non_menu_files_preserved': 171,
            'rollback': SWITCH.backup, 'rollback_sha256': sha(backup), 'overlay_sha256': new,
            'manual_entries': json.loads((WORK/'verified.json').read_bytes())['manual_entries'],
            'default': 'cpu-features', 'timeout': -1, 'ejected': True, 'internal_media_modified': False,
            'ssd_write_path': False, 'raw_writes':False,
            'disk_erase':False, 'hardware_execution': False, 'install_ready': False}


if __name__ == '__main__':
    require(len(sys.argv) == 1, 'fixed transaction only')
    record(OUTPUT, verify())
