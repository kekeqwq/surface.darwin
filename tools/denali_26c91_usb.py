"""Only --deploy may switch the menu of the pinned reattached SanDisk. No access to the Surface SSD."""
import argparse
import json
import os
import shutil
import tempfile
from pathlib import Path

import denali_ssd_nvme_usb as previous
import denali_26c91_bundle as bundle
from denali_protection_usb import current, idle, store
from denali_26c91_bundle import SWITCH, live, usb
from r0 import require, sha
from sources import ROOT

WORK = ROOT/'build/ssd-c91-nfxjawkw'
MANIFEST = 'f755d310f293ad7412bb2c4440fb6f8ffaf45ea15c96df3546875858991135be'


def predecessor():
    doc = live.receipt.OUTPUT
    attachment, = previous.WORK.glob('attachment-*.json')
    require(sha(doc) == live.USB and sha(attachment) == json.loads(doc.read_bytes())['attachment']['attachment_sha256'],
            'different SSD06 attachment')
    return json.loads(attachment.read_bytes()) | {'identity': previous.predecessor()['identity']}


def inputs():
    require(os.geteuid() and WORK.resolve(strict=True)==WORK and WORK.stat().st_uid==os.geteuid() and
            sha(WORK/'verified.json')==MANIFEST and sha(live.OUTPUT)==bundle.HARDWARE, 'other bundle')
    predecessor()
    item = json.loads((WORK/'verified.json').read_bytes())
    require(item == bundle.manifest(WORK), 'different field files')
    return bundle.inputs(), item['files']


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


def inventory(records,dev):
    import stat
    for name in records:
        p=usb.MOUNT/name
        st=p.lstat()
        require(p.resolve(strict=True)==p and st.st_dev==dev and stat.S_ISREG(st.st_mode),
                'missing or redirected prior file')


def deploy():
    print('Verifying the SSD07a NS1 reader and SSD07b 26C91, prior attachment and manual XNU entry', flush=True)
    old, new = inputs()
    receipt = WORK/'usb-readback.json'
    require(len(old) == SWITCH.prior_count and set(new) == bundle.FILES and set(old) & set(new) == {usb.ACTIVE} and
            not os.path.lexists(receipt) and not list(WORK.glob('attachment-*.json')) and
            not list(WORK.glob('ssd-c91-usb-prior-*')), 'already used or wrong file set')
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
    local = Path(tempfile.mkdtemp(prefix='ssd-c91-usb-prior-', dir=WORK))/Path(SWITCH.backup).name

    def remount(writable):
        guard()
        print(usb.disk('unmount', part).decode().strip(), flush=True)
        guard()
        args = ('mount', part) if writable else ('mount', 'readOnly', part)
        print(usb.disk(*args).decode().strip(), flush=True)
        guard()
        return usb.mounted(whole, part, writable)

    dev = remount(False)
    # Inspect every old path and authenticate active EFI entries on both
    # mounts. Compare all 178 hashes on the final read-only pass.
    paths={'EFI/BOOT/BOOTAA64.EFI',usb.ACTIVE}
    paths.update(bundle.PAYLOAD+n for n in
                 ('SsdNvm.efi','SsdRegs.efi','SsdRead.efi','SsdGpt.efi','CpuFeatures.efi'))
    active={k:old[k] for k in paths}
    print('Checking prior paths and seven active boot files read-only', flush=True)
    inventory(old,dev)
    usb.preflight(usb.MOUNT,dev,active,new,SWITCH)
    guard()
    original = (usb.MOUNT/usb.ACTIVE).read_bytes()
    with local.open('xb') as f:
        f.write(original)
        f.flush()
        os.fsync(f.fileno())
    require(sha(local) == old[usb.ACTIVE], 'wrong backup')
    print('read-only preflight: 172 paths and 7 digests, local backup verified', flush=True)
    dev = remount(True)
    guard()
    print('Stage with second preflight and menu last', flush=True)
    inventory(old,dev)
    delta=usb.stage(usb.MOUNT, dev, overlay, active, new, original, SWITCH)
    result=old|delta
    guard()
    dev = remount(False)
    print('Checking 178 files on the read-only remount', flush=True)
    usb.verify(usb.MOUNT, result, dev)
    require(result == old | new | {SWITCH.backup: old[usb.ACTIVE]} and len(result) == 178 and
            sum(result[k] == v for k, v in old.items()) == 171 and not os.path.lexists(usb.MOUNT/SWITCH.pending) and
            (usb.MOUNT/SWITCH.backup).read_bytes() == local.read_bytes() == original, 'readback or rollback mismatch')
    guard()
    print(usb.disk('eject', whole).decode().strip(), flush=True)
    require(not os.path.ismount(usb.MOUNT), 'still mounted')
    store(receipt, {'prior_receipt_sha256_by_path': old, 'preflight_sha256': active, 'read_only_remount_sha256': result, 'volume_uuid': usb.UUID,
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
        print('Verified field SSD07a NS1 reader and SSD07b 26C91 and menu locally. No device opened.')
