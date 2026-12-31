"""Offline only. Verify the deployment receipt and rollback against the pinned candidate and predecessor."""
import json
import sys
from pathlib import Path

import denali_prematch_usb as deploy
from denali_prematch_usb import CANDIDATE, MANIFEST, PIN, SWITCH, WORK, bundle, usb
from denali_protection_evidence import record
from r0 import require, sha
from sources import ROOT

OUTPUT = ROOT/'evidence/denali-prematch-usb.json'


def verify():
    require(sha(CANDIDATE) == PIN and sha(WORK/'verified.json') == MANIFEST, 'different candidate')
    doc = json.loads(CANDIDATE.read_bytes())
    require(sha(bundle.audit.EVIDENCE) == doc['tcg_sha256'] == bundle.CONTROL and
            sha(bundle.display.EVIDENCE) == doc['wide_tcg_sha256'] == bundle.WIDE and
            sha(deploy.live.OUTPUT) == deploy.LIVE and
            json.loads(deploy.live.OUTPUT.read_bytes()) == deploy.live.verify() and all(sha(ROOT/k) == h for k, h in doc['inputs'].items())
            and doc['manifest'] == json.loads((WORK/'verified.json').read_bytes()), 'candidate source or capture drift')
    old = bundle.baseline()
    new = doc['manifest']['files']
    bundle.check_files(WORK, new)
    attachment, = WORK.glob('attachment-*.json')
    require(attachment.resolve() == attachment and not attachment.is_symlink() and
            (WORK/'usb-readback.json').resolve() == WORK/'usb-readback.json', 'redirected attachment or receipt')
    history = deploy.predecessor()
    conn = json.loads(attachment.read_bytes())
    receipt = WORK/'usb-readback.json'
    saved = json.loads(receipt.read_bytes())
    ids = [conn['entry'], *conn['media_ids'], conn['interface']]
    require(len(set(ids)) == 4 and conn['session'] != history['session'] and
            not set(ids).intersection([history['entry'], *history['media_ids'], history['interface']]) and
            conn['media'] == [saved['disk_at_deployment'], saved['partition_at_deployment']], 'wrong attachment')
    require(attachment.name == f"attachment-{conn['session']}.json" and
            doc['manual_entry'] == bundle.TITLE and doc['stop'] == 'S137' and doc['args'] == 'window-auto=0' and
            doc['default'] == 'cpu-features' and doc['timeout_ms'] == -1 and doc['autoload'] is False,
            'wrong origin or menu')
    local, = WORK.glob('pre-match-usb-prior-*/'+Path(SWITCH.backup).name)
    after = saved['read_only_remount_sha256']
    require(len(old) == 141 and set(old) & set(new) == {usb.ACTIVE} and len(new) == 5
            and new[usb.ACTIVE] != old[usb.ACTIVE] and SWITCH.pending not in after, 'wrong release delta')
    require(saved['before_sha256'] == old and len(after) == 146 and
            after == old | new | {SWITCH.backup: old[usb.ACTIVE]} and
            sum(after[k] == v for k, v in old.items()) == 140 and
            local.resolve() == local == ROOT/saved['local_rollback'] and sha(local) == old[usb.ACTIVE] and
            saved['volume_uuid'] == usb.UUID and saved['whole_bytes'] == usb.SIZE and saved['ejected'] is True and
            saved['internal_media_modified'] is saved['hardware_execution'] is False, 'bad inventory or rollback')
    log = (WORK/'deploy.log').read_text()
    require(log.count(' unmounted\n') == log.count(' mounted\n') == 3 and
            log.count('read-only preflight: 141 files; local backup verified') == 1 and
            log.count('Staging after second preflight') == 1 and
            log.count('Checking 146 files on the read-only remount') == 1 and
            log.endswith('146 files verified\n') and
            'Traceback' not in log, 'different transaction')
    return {'scope': 'One manual pre-match terminal diagnostic on the designated removable test disk. No Surface execution inferred.',
            'candidate_sha256': PIN, 'manifest_sha256': MANIFEST, 'deployment_tool_sha256': sha(Path(deploy.__file__)),
            'prior_usb_sha256': bundle.USB, 'prior_receipt_sha256': bundle.RECEIPT,
            'prior_live_sha256': deploy.LIVE, 'receipt_sha256': sha(receipt), 'deployment_log_sha256': sha(WORK/'deploy.log'),
            'attachment': {'attachment_sha256': sha(attachment), 'new_session': True, 'new_interface_and_media': True,
                           'same_serial_vendor_product_and_topology': True, 'same_pinned_port': True,
                           'forced_unmount': False, 'usb_reset': False},
            'preflight_files': len(old), 'read_only_remount_files': len(after), 'prior_non_menu_files_preserved': 140,
            'rollback': SWITCH.backup, 'rollback_sha256': sha(local), 'overlay_sha256': new,
            'manual_entry': bundle.TITLE, 'args': doc['args'], 'stop': doc['stop'], 'ejected': True, 'internal_media_modified': False,
            'first_entry_confirmation': True, 'required_key': 'M', 'default': doc['default'], 'timeout_ms': -1,
            'general_matching_requested': False, 'hardware_execution': False, 'install_ready': False}


if __name__ == '__main__':
    require(len(sys.argv) == 1, 'offline verification only')
    record(OUTPUT, verify())
