"""Recheck the pinned offline report and the returned text-hint frame. Only --deploy operates on DENALIP2."""
import argparse
import json
import os
import shutil
import tempfile
from pathlib import Path

import denali_prematch_bundle as bundle
import denali_text_hint_live as live
import denali_text_hint_usb as previous
from denali_prematch_bundle import SWITCH, usb
from denali_prematch_evidence import CANDIDATE, MANIFEST, WORK
from denali_protection_usb import current, idle, store
from r0 import require, sha
from sources import ROOT

PIN = '789b942db169eb5204dbbe5e320b920b061bf8de5ff7c8bace1dd8f50757d454'
LIVE = '93b21735e83c4c8865b934cbeb4626999adff77cbc4a883684f762cfd6cd51ed'


def predecessor():
    doc = live.receipt.OUTPUT
    attachment, = previous.WORK.glob('attachment-*.json')
    require(sha(doc) == live.USB and sha(attachment) == json.loads(doc.read_bytes())['attachment']['attachment_sha256'],
            'other prior attachment')
    return json.loads(attachment.read_bytes()) | {'identity': previous.predecessor()['identity']}


def inputs():
    require(os.geteuid() and bundle.tcg.cal.private(WORK) and sha(WORK/'verified.json') == MANIFEST and
            sha(CANDIDATE) == PIN and sha(live.OUTPUT) == LIVE, 'unqualified candidate or missing S049')
    predecessor()
    prior = json.loads(live.OUTPUT.read_bytes())
    require(prior == live.verify() and prior['manual_entry_seen'] == bundle.previous.TITLE and
            prior['record']['label'] == 'S049' and prior['usb_evidence_sha256'] == bundle.USB and
            prior['receipt_sha256'] == bundle.RECEIPT and prior['machine_lockdown_returned'] is True and
            prior['matching_observed'] is False, 'different previous observation or release')
    # The diskless qualification has its own pinned report. Recheck its exact inputs,
    # both field filesets, all staged files and the original USB transaction here.
    doc = json.loads(CANDIDATE.read_bytes())
    require(doc['manifest_sha256'] == MANIFEST and doc['bundle'] == str(WORK.relative_to(ROOT)) and
            sha(bundle.audit.EVIDENCE) == doc['tcg_sha256'] == bundle.CONTROL and
            sha(bundle.display.EVIDENCE) == doc['wide_tcg_sha256'] == bundle.WIDE and
            all(sha(ROOT/path) == pin for path, pin in doc['inputs'].items()) and
            doc['manual_entry'] == bundle.TITLE and doc['stop'] == 'S137', 'different release inputs')
    item = json.loads((WORK/'verified.json').read_bytes())
    require(item == doc['manifest'] == bundle.manifest(WORK, item['files'], bundle.linked.verify()),
            'field linkage or manifest drift')
    bundle.check_files(WORK, item['files'])
    bundle.rehearsal(WORK, item['files'])
    require(sha(CANDIDATE) == PIN and sha(WORK/'verified.json') == MANIFEST and sha(live.OUTPUT) == LIVE,
            'changed evidence')
    return bundle.baseline(), item['files']


def reserve(whole, part, prior):
    start = current(whole, part, prior)
    require(not list(WORK.glob('attachment-*.json')), 'already reserved; do not retry this transaction')
    path = WORK/f'attachment-{start["session"]}.json'
    store(path, start)
    pin = sha(path)

    def guard():
        require(sha(path) == pin and current(whole, part, prior) == start, 'USB attachment changed')

    guard()
    return guard


def deploy():
    print('Verifying text hint S049 and both pre-match field builds', flush=True)
    old, new = inputs()
    receipt = WORK/'usb-readback.json'
    require(len(old) == SWITCH.prior_count and set(new) == bundle.FILES and set(old) & set(new) == {usb.ACTIVE} and
            not os.path.lexists(receipt) and not list(WORK.glob('attachment-*.json')) and
            not list(WORK.glob('pre-match-usb-prior-*')), 'already used or wrong file set')
    print('Local checks complete. Identifying fresh attachment', flush=True)
    prior = predecessor()
    whole, part = usb.find_target()
    current(whole, part, prior)
    usb.mounted(whole, part, True)
    overlay = WORK/'overlay'
    require(shutil.disk_usage(usb.MOUNT).free > (128 << 20)+sum((overlay/k).stat().st_size for k in new) and
            shutil.disk_usage(ROOT).free > 12 << 30, 'USB or host space')
    idle()
    guard = reserve(whole, part, prior)
    local = Path(tempfile.mkdtemp(prefix='pre-match-usb-prior-', dir=WORK))/Path(SWITCH.backup).name

    def remount(writable):
        guard()
        print(usb.disk('unmount', part).decode().strip(), flush=True)
        guard()
        args = ('mount', part) if writable else ('mount', 'readOnly', part)
        print(usb.disk(*args).decode().strip(), flush=True)
        guard()
        return usb.mounted(whole, part, writable)

    dev = remount(False)
    print('Checking the 141 prior files read-only', flush=True)
    usb.preflight(usb.MOUNT, dev, old, new, SWITCH)
    guard()
    original = (usb.MOUNT/usb.ACTIVE).read_bytes()
    with local.open('xb') as f:
        f.write(original)
        f.flush()
        os.fsync(f.fileno())
    require(sha(local) == old[usb.ACTIVE], 'wrong backup')
    print('read-only preflight: 141 files; local backup verified', flush=True)
    dev = remount(True)
    guard()
    print('Staging after second preflight', flush=True)
    result = usb.stage(usb.MOUNT, dev, overlay, old, new, original, SWITCH)
    guard()
    dev = remount(False)
    print('Checking 146 files on the read-only remount', flush=True)
    usb.verify(usb.MOUNT, result, dev)
    require(result == old | new | {SWITCH.backup: old[usb.ACTIVE]} and len(result) == 146 and
            sum(result[k] == v for k, v in old.items()) == 140 and not os.path.lexists(usb.MOUNT/SWITCH.pending) and
            (usb.MOUNT/SWITCH.backup).read_bytes() == local.read_bytes() == original, 'readback or rollback mismatch')
    guard()
    print(usb.disk('eject', whole).decode().strip(), flush=True)
    require(not os.path.ismount(usb.MOUNT), 'still mounted')
    store(receipt, {'before_sha256': old, 'read_only_remount_sha256': result, 'volume_uuid': usb.UUID,
                    'whole_bytes': usb.SIZE, 'disk_at_deployment': whole, 'partition_at_deployment': part,
                    'local_rollback': str(local.relative_to(ROOT)), 'ejected': True, 'hardware_execution': False,
                    'internal_media_modified': False})
    print(receipt, len(result), 'files verified', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--deploy', action='store_true')
    options = parser.parse_args()
    os.umask(0o077)
    if options.deploy:
        deploy()
    else:
        inputs()
        print('Verified text hint S049, pre-match candidate and menu locally. No device opened.')
