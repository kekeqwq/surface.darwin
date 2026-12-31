"""Offline verification of the one removable GIC ID survey transaction."""
import json
import sys
from pathlib import Path

import denali_gic_id_usb as deploy
from denali_gic_id_usb import PIN, SWITCH, TESTED, WORK, bundle, live, usb
from denali_protection_evidence import record
from r0 import require, sha
from sources import ROOT

OUTPUT = ROOT/'evidence/denali-gic-id-usb.json'


def verify():
    before, new = deploy.inputs()
    attachment, = WORK.glob('attachment-*.json')
    receipt = WORK/'usb-readback.json'
    log = WORK/'deploy.log'
    backup, = WORK.glob('gic-id-usb-prior-*/'+Path(SWITCH.backup).name)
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
    require(saved['before_sha256'] == before and len(before) == 146 and len(after) == 150 and
            after == before | new | {SWITCH.backup: before[usb.ACTIVE]} and len(new) == 4 and
            sum(after[k] == v for k, v in before.items()) == 145 and
            new[usb.ACTIVE] != before[usb.ACTIVE] and SWITCH.pending not in after and
            ROOT/saved['local_rollback'] == backup and sha(backup) == before[usb.ACTIVE] and
            saved['volume_uuid'] == usb.UUID and saved['whole_bytes'] == usb.SIZE and saved['ejected'] is True and
            saved['internal_media_modified'] is saved['hardware_execution'] is False, 'bad receipt or rollback')
    remount = [f'Volume {usb.VOLUME} on {part} {action}' for action in ('unmounted', 'mounted')]
    lines = log.read_text().splitlines()
    require(lines == ['Verifying pre-match S137 and the read-only GIC ID builds',
            'Local checks complete. Identifying fresh attachment', *remount, 'Checking the 146 prior files read-only',
            'read-only preflight: 146 files; local backup verified', *remount,
            'Stage with second preflight and menu last', *remount, 'Checking 150 files on the read-only remount',
            f'Disk {whole} ejected', f'{receipt} 150 files verified'], 'unexpected transaction sequence')
    return {'scope': 'Single manual synthetic GIC ID marker. A completed transfer does not show a board read.',
            'candidate_sha256': PIN, 'manifest_sha256': deploy.MANIFEST, 'controls_sha256': TESTED,
            'deployment_tool_sha256': sha(Path(deploy.__file__)), 'prior_live_sha256': bundle.LIVE,
            'prior_usb_sha256': live.USB, 'prior_receipt_sha256': live.RECEIPT,
            'receipt_sha256': sha(receipt), 'deployment_log_sha256': sha(log),
            'attachment': {'attachment_sha256': sha(attachment), 'new_session': True, 'new_interface_and_media': True,
                           'same_serial_vendor_product_and_topology': True, 'same_pinned_port': True,
                           'forced_unmount': False, 'usb_reset': False},
            'preflight_files': len(before), 'read_only_remount_files': len(after), 'prior_non_menu_files_preserved': 145,
            'rollback': SWITCH.backup, 'rollback_sha256': sha(backup), 'overlay_sha256': new,
            'manual_entry': bundle.TITLE, 'args': 'window-auto=0', 'ejected': True, 'internal_media_modified': False,
            'first_entry_confirmation': True, 'required_key': 'M', 'default': 'cpu-features', 'timeout_ms': -1,
            'payload': 'standalone', 'expected_gicd_reads': [hex(a) for a in bundle.survey.ADDR],
            'xnu_transfer': False, 'gic_write_requested': False, 'hardware_execution': False, 'install_ready': False}


if __name__ == '__main__':
    require(len(sys.argv) == 1, 'offline checks only')
    record(OUTPUT, verify())
