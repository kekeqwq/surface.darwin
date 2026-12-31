"""Only --deploy may switch the menu of the pinned reattached SanDisk. No access to the Surface SSD."""
import argparse
import json
import os
import shutil
import tempfile
from pathlib import Path

import denali_gic_id_usb as previous
import denali_ssd_gpt as bundle
from denali_protection_usb import current, idle, store
from denali_ssd_gpt import SWITCH, live, usb
from r0 import require, sha
from sources import ROOT

WORK = ROOT/'build/ssd-gpt-lv0pc55w'
MANIFEST = 'd21834ee0bdf4ee15bddb18d0d9b6d600dd8369ad668d480cf149c3fe0889f28'
EFI = 'e1f04944bc9f71dcc84248480c71977abd2f4b2d88ed3e495bc8b267dcc3696d'


def predecessor():
    doc = live.receipt.OUTPUT
    attachment, = previous.WORK.glob('attachment-*.json')
    require(sha(doc) == live.USB and sha(attachment) == json.loads(doc.read_bytes())['attachment']['attachment_sha256'],
            'different GIC ID attachment')
    return json.loads(attachment.read_bytes()) | {'identity': previous.predecessor()['identity']}


def inputs():
    require(os.geteuid() and WORK.resolve(strict=True) == WORK and WORK.stat().st_uid == os.geteuid() and
            sha(WORK/'verified.json') == MANIFEST and sha(WORK/bundle.DRIVER) == EFI, 'other bundle')
    predecessor()
    item = json.loads((WORK/'verified.json').read_bytes())
    require(item == bundle.manifest(WORK) and item['efi']['sha256'] == EFI, 'different manual image')
    baseline = bundle.baseline()
    return baseline, item['files']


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
    print('Verifying the SSD reader, prior attachment and manual XNU entry', flush=True)
    old, new = inputs()
    receipt = WORK/'usb-readback.json'
    require(len(old) == SWITCH.prior_count and set(new) == bundle.FILES and set(old) & set(new) == {usb.ACTIVE} and
            not os.path.lexists(receipt) and not list(WORK.glob('attachment-*.json')) and
            not list(WORK.glob('ssd-gpt-usb-prior-*')), 'already used or wrong file set')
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
    local = Path(tempfile.mkdtemp(prefix='ssd-gpt-usb-prior-', dir=WORK))/Path(SWITCH.backup).name

    def remount(writable):
        guard()
        print(usb.disk('unmount', part).decode().strip(), flush=True)
        guard()
        args = ('mount', part) if writable else ('mount', 'readOnly', part)
        print(usb.disk(*args).decode().strip(), flush=True)
        guard()
        return usb.mounted(whole, part, writable)

    dev = remount(False)
    print('Checking the 150 prior files read-only', flush=True)
    usb.preflight(usb.MOUNT, dev, old, new, SWITCH)
    guard()
    original = (usb.MOUNT/usb.ACTIVE).read_bytes()
    with local.open('xb') as f:
        f.write(original)
        f.flush()
        os.fsync(f.fileno())
    require(sha(local) == old[usb.ACTIVE], 'wrong backup')
    print('read-only preflight: 150 files; local backup verified', flush=True)
    dev = remount(True)
    guard()
    print('Stage with second preflight and menu last', flush=True)
    result = usb.stage(usb.MOUNT, dev, overlay, old, new, original, SWITCH)
    guard()
    dev = remount(False)
    print('Checking 156 files on the read-only remount', flush=True)
    usb.verify(usb.MOUNT, result, dev)
    require(result == old | new | {SWITCH.backup: old[usb.ACTIVE]} and len(result) == 156 and
            sum(result[k] == v for k, v in old.items()) == 149 and not os.path.lexists(usb.MOUNT/SWITCH.pending) and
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
        print('Verified field SSD reader and menu locally. No device opened.')
