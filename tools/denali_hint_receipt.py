"""Verify and summarize the one menu-only update locally. No device access."""
import json
import sys
from pathlib import Path

import denali_hint_usb as deploy
from denali_hint_usb import SWITCH, WORK, bundle, controls, live, usb
from denali_protection_evidence import record
from r0 import require, sha
from sources import ROOT

OUTPUT = ROOT/'evidence/denali-hint-usb.json'


def inventory(old, new, after):
    require(set(new) == {usb.ACTIVE} and new[usb.ACTIVE] == deploy.MENU_SHA != old[usb.ACTIVE] and
            len(old) == 135 and len(after) == 136 and after == old | new | {SWITCH.backup: old[usb.ACTIVE]} and
            sum(after[k] == v for k, v in old.items()) == 134 and
            SWITCH.pending not in after, 'expected previous files, untouched binaries and one backup')


def verify():
    require(sha(controls.EVIDENCE) == deploy.CONTROL and sha(WORK/'menu-serial.log') == deploy.REHEARSAL and
            all(sha(ROOT/k) == v for k, v in json.loads(controls.EVIDENCE.read_bytes())['inputs'].items()),
            'control or menu drift')
    before = bundle.baseline()
    new = bundle.check_files(WORK, before)
    raw = WORK/'usb-readback.json'
    receipt = json.loads(raw.read_bytes())
    inventory(before, new, receipt['read_only_remount_sha256'])
    attachment, = WORK.glob('attachment-*.json')
    last = deploy.predecessor()
    now = json.loads(attachment.read_bytes())
    ids = [now['entry'], now['interface'], *now['media_ids']]
    require(now['session'] != last['session'] and len(set(ids)) == 4 and
            not set(ids).intersection([last['entry'], last['interface'], *last['media_ids']]) and
            now['media'] == [receipt['disk_at_deployment'], receipt['partition_at_deployment']], 'stale attachment')
    backup, = WORK.glob('hint-usb-prior-*/'+Path(SWITCH.backup).name)
    require(receipt['before_sha256'] == before and receipt['volume_uuid'] == usb.UUID and
            receipt['whole_bytes'] == usb.SIZE and receipt['ejected'] is True and
            receipt['internal_media_modified'] is receipt['hardware_execution'] is False and
            backup == backup.resolve() == ROOT/receipt['local_rollback'] and sha(backup) == before[usb.ACTIVE],
            'inconsistent receipt')
    log = (WORK/'deploy.log').read_text()
    require(log.count(' unmounted\n') == log.count(' mounted\n') == 3 and
            log.count('read-only preflight: 135 files; local backup verified') == 1 and
            log.count('Staging menu only after second preflight') == 1 and
            log.endswith('136 files verified\n') and 'Traceback' not in log, 'unexpected device log')
    return {'scope': 'One external menu switch and backup. No machine boot inferred from a USB receipt.',
            'prior_usb_sha256': live.USB, 'prior_receipt_sha256': live.RECEIPT,
            'prior_live_sha256': bundle.LIVE, 'tcg_sha256': deploy.CONTROL, 'receipt_sha256': sha(raw),
            'deployment_tool_sha256': sha(Path(deploy.__file__)), 'deployment_log_sha256': sha(WORK/'deploy.log'),
            'menu_rehearsal_log_sha256': deploy.REHEARSAL, 'manual_entry': bundle.TITLE, 'args': bundle.ARGS,
            'default': 'cpu-features', 'timeout_ms': -1, 'stop': 'S049',
            'overlay_sha256': new, 'rollback': SWITCH.backup, 'rollback_sha256': sha(backup),
            'unchanged_field_inputs': {k: before[k] for k in sorted(bundle.previous.FILES-{usb.ACTIVE})},
            'preflight_files': len(before), 'prior_non_menu_files_preserved': 134, 'read_only_remount_files': 136,
            'attachment': {'attachment_sha256': sha(attachment), 'new_session': True, 'new_interface_and_media': True,
                           'same_vendor_product_serial_port_topology': True, 'forced_unmount': False, 'usb_reset': False},
            'ejected': True, 'internal_media_modified': False, 'hardware_execution': False, 'install_ready': False}


if __name__ == '__main__':
    require(len(sys.argv) == 1, 'local record only')
    record(OUTPUT, verify())
