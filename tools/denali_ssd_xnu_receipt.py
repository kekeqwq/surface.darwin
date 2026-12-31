"""Bind the deployed SSD menu to its readback and backup without opening any disk."""
import json
import sys
import tomllib
from pathlib import Path

import denali_ssd_xnu_usb as deploy
import denali_ssd_xnu_eject as final
from denali_protection_evidence import record
from denali_ssd_xnu_usb import SWITCH, WORK, bundle, live, usb
from r0 import require, sha
from sources import ROOT

OUTPUT = ROOT/'evidence/denali-ssd-xnu-usb.json'


def verify():
    before, new = deploy.inputs()
    attachment, = WORK.glob('attachment-*.json')
    receipt = WORK/'usb-readback.json'
    log = WORK/'deploy.log'
    backup, = WORK.glob('ssd-regs-usb-prior-*/'+Path(SWITCH.backup).name)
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
    require(saved['before_sha256'] == before and len(before) == 163 and len(after) == 168 and
            after == before | new | {SWITCH.backup: before[usb.ACTIVE]} and len(new) == 5 and
            sum(after[k] == v for k, v in before.items()) == 162 and
            new[usb.ACTIVE] != before[usb.ACTIVE] and SWITCH.pending not in after and
            ROOT/saved['local_rollback'] == backup and sha(backup) == before[usb.ACTIVE] and
            saved['volume_uuid'] == usb.UUID and saved['whole_bytes'] == usb.SIZE and saved['ejected'] is True and
            saved['internal_media_modified'] is saved['hardware_execution'] is False, 'bad receipt or rollback')
    remount = [f'Volume {usb.VOLUME} on {part} {action}' for action in ('unmounted', 'mounted')]
    lines = log.read_text().splitlines()
    finish = WORK/'eject.log'
    require(sha(log)==final.LOG and sha(attachment)==final.ATTACH and
            sha(finish)=='475d0aea396794fddf1a2506b62609589ab0bf1a18ea4983a7f0073fa42bdc1f' and
            sha(receipt)=='2c183da80587028a94142c30a47c39f23dc91515f0fff92f6cf4076bf723b027' and
            'loginwindow' in lines[13] and "['/usr/sbin/diskutil', 'eject'," in lines[-1] and
            lines[:12] == ['Verifying the SSD04 observer, prior attachment and manual XNU entry',
            'Local checks complete. Identifying fresh attachment', *remount, 'Checking the 163 prior files read-only',
            'read-only preflight: 163 files; local backup verified', *remount,
            'Stage with second preflight and menu last', *remount, 'Checking 168 files on the read-only remount'] and
            finish.read_text().splitlines()==['Same read-only attachment. Overlay and backup verified.',
            f'Disk {whole} ejected', f'{receipt} 168 files verified'], 'unexpected transaction sequence')
    return {'scope':'Removable USB. XNU SSD04 register observation, no storage commands.',
            'manifest_sha256':deploy.MANIFEST,'efi_sha256':new[bundle.PAYLOAD+bundle.DRIVER],
            'image_sha256':bundle.IMAGE,'deployment_tool_sha256':sha(Path(deploy.__file__)),
            'prior_ssd_live_sha256':bundle.build.PINS[live.OUTPUT],
            'prior_cpu_live_sha256':bundle.build.PINS[live.CPU],
            'prior_usb_sha256':live.USB,'prior_receipt_sha256':live.RAW,
            'receipt_sha256': sha(receipt), 'deployment_log_sha256': sha(log),
            'eject_log_sha256':sha(finish),'eject_tool_sha256':sha(Path(final.__file__)),
            'ejection':'Initial loginwindow dissent after full readback. Rechecked overlay and backup on same read-only session. Normal eject succeeded.',
            'attachment': {'attachment_sha256': sha(attachment), 'new_session': True, 'new_interface_and_media': True,
                           'same_serial_vendor_product_and_topology': True, 'same_pinned_port': True,
                           'forced_unmount': False, 'usb_reset': False},
            'preflight_files': len(before), 'read_only_remount_files': len(after), 'prior_non_menu_files_preserved': 162,
            'rollback': SWITCH.backup, 'rollback_sha256': sha(backup), 'overlay_sha256': new,
            'manual_entries': [i['title'] for i in tomllib.loads(deploy.menu())['entry']],
            'default': 'cpu-features', 'timeout': -1, 'ejected': True, 'internal_media_modified': False,
            'ssd_write_path':False,'raw_writes':False,'hardware_base':'26C5035r diagnostic only',
            'disk_erase':False, 'hardware_execution': False, 'install_ready': False}


if __name__ == '__main__':
    require(len(sys.argv) == 1, 'fixed transaction only')
    record(OUTPUT, verify())
