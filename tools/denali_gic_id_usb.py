"""Only --deploy stages the qualified read-only GIC ID survey on the known reattached SanDisk."""
import argparse
import json
import os
import shutil
import tempfile
from pathlib import Path

import denali_gic_id_bundle as bundle
from denali_gic_id_bundle import SWITCH, live, usb
from denali_gic_id_evidence import CANDIDATE, MANIFEST, TCG, WORK, reports
from denali_protection_usb import current, idle, store
from r0 import require, sha
from sources import ROOT

PIN = '931357d87a31a6bb9b247ba128ca1d2ab9baeed22b70df39bd7625668cc994c6'
TESTED = 'b7a60d642be24dd16cb860fb6bb8921d1a4bc33cf6b25bbfe0163e19c1071a78'


def predecessor():
    doc = live.receipt.OUTPUT
    attachment, = live.deploy.WORK.glob('attachment-*.json')
    require(sha(doc) == live.USB and sha(attachment) == json.loads(doc.read_bytes())['attachment']['attachment_sha256'],
            'other prior attachment')
    return json.loads(attachment.read_bytes()) | {'identity': live.deploy.predecessor()['identity']}


def inputs():
    require(os.geteuid() and sha(CANDIDATE) == PIN and sha(TCG) == TESTED and
            sha(WORK/'verified.json') == MANIFEST and sha(live.OUTPUT) == bundle.LIVE, 'unqualified candidate')
    predecessor()
    prior = json.loads(live.OUTPUT.read_bytes())
    require(prior == live.verify() and prior['manual_entry_seen'] == live.TITLE and
            prior['record']['label'] == 'S137' and prior['usb_evidence_sha256'] == live.USB and
            prior['receipt_sha256'] == live.RECEIPT and prior['zalloc_iokit_lockdown_returned'] is True and
            prior['matching_observed'] is False, 'missing pre-match field observation')
    audit, release = reports()
    require(json.loads(TCG.read_bytes()) == audit and json.loads(CANDIDATE.read_bytes()) == release and
            sha(CANDIDATE) == PIN and sha(TCG) == TESTED and sha(live.OUTPUT) == bundle.LIVE,
            'controls, prior frame or candidate drift')
    return bundle.baseline(), release['manifest']['files']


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
    print('Verifying pre-match S137 and the read-only GIC ID builds', flush=True)
    old, new = inputs()
    receipt = WORK/'usb-readback.json'
    require(len(old) == SWITCH.prior_count and set(new) == bundle.FILES and set(old) & set(new) == {usb.ACTIVE} and
            not os.path.lexists(receipt) and not list(WORK.glob('attachment-*.json')) and
            not list(WORK.glob('gic-id-usb-prior-*')), 'already used or wrong file set')
    print('Local checks complete. Identifying fresh attachment', flush=True)
    prior = predecessor()
    whole, part = usb.find_target()
    current(whole, part, prior)
    usb.mounted(whole, part, True)
    overlay = WORK/'overlay'
    require(shutil.disk_usage(usb.MOUNT).free > (128 << 20)+sum((overlay/k).stat().st_size for k in new) and
            shutil.disk_usage(ROOT).free > 128 << 20, 'USB or host space')
    idle()
    guard = reserve(whole, part, prior)
    local = Path(tempfile.mkdtemp(prefix='gic-id-usb-prior-', dir=WORK))/Path(SWITCH.backup).name

    def remount(writable):
        guard()
        print(usb.disk('unmount', part).decode().strip(), flush=True)
        guard()
        args = ('mount', part) if writable else ('mount', 'readOnly', part)
        print(usb.disk(*args).decode().strip(), flush=True)
        guard()
        return usb.mounted(whole, part, writable)

    dev = remount(False)
    print('Checking the 146 prior files read-only', flush=True)
    usb.preflight(usb.MOUNT, dev, old, new, SWITCH)
    guard()
    original = (usb.MOUNT/usb.ACTIVE).read_bytes()
    with local.open('xb') as f:
        f.write(original)
        f.flush()
        os.fsync(f.fileno())
    require(sha(local) == old[usb.ACTIVE], 'wrong backup')
    print('read-only preflight: 146 files; local backup verified', flush=True)
    dev = remount(True)
    guard()
    print('Stage with second preflight and menu last', flush=True)
    result = usb.stage(usb.MOUNT, dev, overlay, old, new, original, SWITCH)
    guard()
    dev = remount(False)
    print('Checking 150 files on the read-only remount', flush=True)
    usb.verify(usb.MOUNT, result, dev)
    require(result == old | new | {SWITCH.backup: old[usb.ACTIVE]} and len(result) == 150 and
            sum(result[k] == v for k, v in old.items()) == 145 and not os.path.lexists(usb.MOUNT/SWITCH.pending) and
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
        print('Verified S137, standalone GIC ID candidate and menu locally. No device opened.')
