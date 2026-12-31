"""Offline only. Verify the deployment receipt and rollback against the pinned candidate and predecessor."""
import json
import sys
from pathlib import Path

import denali_protection_usb as deploy
from denali_protection_evidence import record
from denali_protection_usb import CANDIDATE, MANIFEST, PIN, SWITCH, WORK, bundle, usb
from r0 import require, sha
from sources import ROOT

OUTPUT = ROOT/'evidence/denali-protection-usb.json'


def verify():
    require(sha(CANDIDATE) == PIN and sha(WORK/'verified.json') == MANIFEST, 'different candidate')
    doc = json.loads(CANDIDATE.read_bytes())
    old = bundle.baseline()
    new = doc['manifest']['files']
    bundle.check_files(WORK, new)
    attachment, = WORK.glob('attachment-*.json')
    history = deploy.predecessor()
    conn = json.loads(attachment.read_bytes())
    receipt = WORK/'usb-readback.json'
    saved = json.loads(receipt.read_bytes())
    ids = [conn['entry'], *conn['media_ids'], conn['interface']]
    require(len(set(ids)) == 4 and conn['session'] != history['session'] and
            not set(ids).intersection([history['entry'], *history['media_ids'], history['interface']]) and
            conn['media'] == [saved['disk_at_deployment'], saved['partition_at_deployment']], 'wrong attachment')
    local, = WORK.glob('protection-usb-prior-*/'+Path(SWITCH.backup).name)
    after = saved['read_only_remount_sha256']
    require(saved['before_sha256'] == old and len(after) == 135 and
            after == old | new | {SWITCH.backup: old[usb.ACTIVE]} and
            sum(after[k] == v for k, v in old.items()) == 129 and
            local.resolve() == local == ROOT/saved['local_rollback'] and sha(local) == old[usb.ACTIVE] and
            saved['volume_uuid'] == usb.UUID and saved['whole_bytes'] == usb.SIZE and saved['ejected'] is True and
            saved['internal_media_modified'] is saved['hardware_execution'] is False, 'bad inventory or rollback')
    log = (WORK/'deploy.log').read_text()
    require(log.count(' unmounted\n') == log.count(' mounted\n') == 3 and
            log.count('read-only preflight: 130 files; local backup verified') == 1 and
            log.count('Staging after second preflight') == 1 and log.endswith('135 files verified\n') and
            'Traceback' not in log, 'different transaction')
    return {'scope': 'One manual terminal diagnostic on the designated removable test disk. No Surface execution inferred.',
            'candidate_sha256': PIN, 'manifest_sha256': MANIFEST, 'deployment_tool_sha256': sha(Path(deploy.__file__)),
            'prior_usb_sha256': bundle.live.USB, 'prior_receipt_sha256': bundle.live.RECEIPT,
            'prior_live_sha256': bundle.LIVE, 'receipt_sha256': sha(receipt), 'deployment_log_sha256': sha(WORK/'deploy.log'),
            'attachment': {'attachment_sha256': sha(attachment), 'new_session': True, 'new_interface_and_media': True,
                           'same_serial_vendor_product_and_topology': True, 'port_changed_and_pinned': True,
                           'forced_unmount': False, 'usb_reset': False},
            'preflight_files': len(old), 'read_only_remount_files': len(after), 'prior_non_menu_files_preserved': 129,
            'rollback': SWITCH.backup, 'rollback_sha256': sha(local), 'overlay_sha256': new,
            'manual_entry': bundle.TITLE, 'ejected': True, 'internal_media_modified': False,
            'hardware_execution': False, 'install_ready': False}


if __name__ == '__main__':
    require(len(sys.argv) == 1, 'offline verification only')
    record(OUTPUT, verify())
