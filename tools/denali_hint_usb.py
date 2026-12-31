"""Recheck the menu locally. Only --deploy writes the prior menu backup and replaces the active menu."""
import argparse
import json
import os
import shutil
import tempfile
from pathlib import Path

import denali_hint_menu as bundle
import denali_hint_verify as controls
import denali_protection_usb as previous
from denali_hint_menu import SWITCH, live, usb
from denali_protection_usb import current, idle, store
from r0 import require, sha
from sources import ROOT

WORK = ROOT/'build/hint-menu-b7ocu428'
MENU_SHA = 'c41bbc8365ef72e064f2249116c4fac386dad968008ef8133b455fb550f71707'
REHEARSAL = 'a91f8207dbbdec2b1266a547c7d0e0da74c426cc1503af980e700e7a67f4b944'
CONTROL = '1e9ddfad0a504bab718582715e6bdd3bf478a3c2e04f7ec005afbb7b00c40039'


def predecessor():
    doc = live.receipt.OUTPUT
    attachment, = previous.WORK.glob('attachment-*.json')
    require(sha(doc) == live.USB and sha(attachment) == json.loads(doc.read_bytes())['attachment']['attachment_sha256'],
            'other prior attachment')
    return json.loads(attachment.read_bytes()) | {'identity': previous.predecessor()['identity']}


def inputs():
    require(os.geteuid() and bundle.tcg.cal.private(WORK) and sha(WORK/'menu-serial.log') == REHEARSAL and
            sha(controls.EVIDENCE) == CONTROL, 'unexpected package or controls')
    pinned = json.loads(controls.EVIDENCE.read_bytes())
    require(all(sha(ROOT/k) == h for k, h in pinned['inputs'].items()) and pinned == controls.verify(),
            'other retained traces')
    old = bundle.baseline()
    new = bundle.check_files(WORK, old)
    require(new == {usb.ACTIVE: MENU_SHA} and MENU_SHA != old[usb.ACTIVE], 'expected menu only')
    predecessor()
    bundle.rehearsal(WORK, old, new)
    return old, new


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
    old, new = inputs()
    receipt = WORK/'usb-readback.json'
    require(len(old) == SWITCH.prior_count and set(new) == bundle.FILES and set(old) & set(new) == {usb.ACTIVE} and
            not os.path.lexists(receipt) and not list(WORK.glob('attachment-*.json')) and
            not list(WORK.glob('hint-usb-prior-*')), 'already used or wrong file set')
    prior = predecessor()
    whole, part = usb.find_target()
    current(whole, part, prior)
    usb.mounted(whole, part, True)
    overlay = WORK/'overlay'
    require(shutil.disk_usage(usb.MOUNT).free > (128 << 20)+sum((overlay/k).stat().st_size for k in new) and
            shutil.disk_usage(ROOT).free > 12 << 30, 'USB or host space')
    idle()
    guard = reserve(whole, part, prior)
    local = Path(tempfile.mkdtemp(prefix='hint-usb-prior-', dir=WORK))/Path(SWITCH.backup).name

    def remount(writable):
        guard()
        print(usb.disk('unmount', part).decode().strip(), flush=True)
        guard()
        args = ('mount', part) if writable else ('mount', 'readOnly', part)
        print(usb.disk(*args).decode().strip(), flush=True)
        guard()
        return usb.mounted(whole, part, writable)

    dev = remount(False)
    print('Checking the 135 prior files read-only', flush=True)
    usb.preflight(usb.MOUNT, dev, old, new, SWITCH)
    guard()
    original = (usb.MOUNT/usb.ACTIVE).read_bytes()
    with local.open('xb') as f:
        f.write(original)
        f.flush()
        os.fsync(f.fileno())
    require(sha(local) == old[usb.ACTIVE], 'wrong backup')
    print('read-only preflight: 135 files; local backup verified', flush=True)
    dev = remount(True)
    guard()
    print('Staging menu only after second preflight', flush=True)
    result = usb.stage(usb.MOUNT, dev, overlay, old, new, original, SWITCH)
    guard()
    dev = remount(False)
    usb.verify(usb.MOUNT, result, dev)
    require(result == old | new | {SWITCH.backup: old[usb.ACTIVE]} and len(result) == 136 and
            sum(result[k] == v for k, v in old.items()) == 134 and not os.path.lexists(usb.MOUNT/SWITCH.pending) and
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
        print('Verified S130, controls, original binaries and menu locally. No device opened.')
