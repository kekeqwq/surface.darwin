"""Only --deploy may switch the menu of the pinned reattached SanDisk. No access to the Surface SSD."""
import argparse
import json
import os
import shutil
import tempfile
import subprocess
from pathlib import Path

import denali_26c91_entry_usb as previous
import denali_26c91_native_field as bundle
from denali_protection_usb import current, idle, store
from denali_26c91_native_field import SWITCH, live, usb
from r0 import require, sha
from sources import ROOT

WORK = ROOT/'build/ssd-r91-2fygk5pq'
MANIFEST = '89bde8ce20fe2616aad8f50ce379a9023d1c1f912ff8996debb60199ea8652f5'


def predecessor():
    doc = live.receipt.OUTPUT
    attachment, = previous.WORK.glob('attachment-*.json')
    require(sha(doc) == live.USB and sha(attachment) == json.loads(doc.read_bytes())['attachment']['attachment_sha256'],
            'different SSD08 attachment')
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


def active_files(old):
    paths={'EFI/BOOT/BOOTAA64.EFI',usb.ACTIVE}
    paths.update(bundle.PAYLOAD+n for n in
                 ('SsdNs7.efi','SsdRead.efi','SsdGpt.efi','CpuFeatures.efi'))
    paths.update(bundle.initial.FILES)
    require(len(paths)==10 and paths<=old.keys(),'other prior menu')
    return {k:old[k] for k in sorted(paths)}


def release(action,target,guard):
    for trial in range(6):
        guard()
        result=subprocess.run(['/usr/sbin/diskutil',action,target],capture_output=True,timeout=45)
        if result.returncode==0:
            print(result.stdout.decode().strip(),flush=True)
            return
        message=(result.stdout+result.stderr).decode(errors='replace').strip()
        print(message,flush=True)
        if 'dissented by PID' not in message or not any(x in message for x in ('mds_stores','loginwindow','mdworker')):
            raise RuntimeError('unexpected diskutil refusal')
    raise RuntimeError('no forced unmount')


def deploy():
    old,new=inputs()
    receipt=WORK/'usb-readback.json'
    require(len(old)==SWITCH.prior_count==183 and set(new)==bundle.FILES and set(old)&set(new)=={usb.ACTIVE} and
            not os.path.lexists(receipt) and not list(WORK.glob('attachment-*.json')) and
            not list(WORK.glob('ssd-r91-usb-prior-*')), 'already used or wrong file set')
    active=active_files(old)
    print('SSD09 media. Check SanDisk, all prior paths and ten active digests.',flush=True)
    prior=predecessor()
    whole,part=usb.find_target()
    current(whole,part,prior)
    dev=usb.mounted(whole,part,True)
    overlay=WORK/'overlay'
    require(shutil.disk_usage(usb.MOUNT).free>(128<<20)+sum((overlay/k).stat().st_size for k in new) and
            shutil.disk_usage(ROOT).free>128<<20,'space')
    idle()
    inventory(old,dev)
    usb.preflight(usb.MOUNT,dev,active,new,SWITCH)
    original=(usb.MOUNT/usb.ACTIVE).read_bytes()
    guard=reserve(whole,part,prior)
    local=Path(tempfile.mkdtemp(prefix='ssd-r91-usb-prior-',dir=WORK))/Path(SWITCH.backup).name
    with local.open('xb') as f:
        f.write(original)
        f.flush()
        os.fsync(f.fileno())
    require(sha(local)==old[usb.ACTIVE] and usb.mounted(whole,part,True)==dev,'prior menu or mount')
    guard()
    print('SSD08 backup verified. Stage four files and change the menu last.',flush=True)
    checked=usb.stage(usb.MOUNT,dev,overlay,active,new,original,SWITCH)
    require(checked==active|new|{SWITCH.backup:old[usb.ACTIVE]} and len(checked)==15,'stage')
    release('unmount',part,guard)
    guard()
    print(usb.disk('mount','readOnly',part).decode().strip(),flush=True)
    guard()
    dev=usb.mounted(whole,part,False)
    intended=old|checked
    print('Checking 188 paths and the 15 active, fallback and rollback digests read-only.',flush=True)
    inventory(intended,dev)
    usb.verify(usb.MOUNT,checked,dev)
    require(len(intended)==188 and not os.path.lexists(usb.MOUNT/SWITCH.pending) and
            (usb.MOUNT/SWITCH.backup).read_bytes()==local.read_bytes()==original,'readback or rollback')
    release('eject',whole,guard)
    require(not os.path.ismount(usb.MOUNT),'still mounted')
    store(receipt,{'prior_receipt_sha256_by_path':old,'preflight_sha256':active,'read_only_remount_sha256':checked,
        'expected_all_sha256':intended,'inventoried_paths':len(intended),'volume_uuid':usb.UUID,
        'whole_bytes':usb.SIZE,'disk_at_deployment':whole,'partition_at_deployment':part,
        'local_rollback':str(local.relative_to(ROOT)),'ejected':True,'hardware_execution':False,
        'internal_media_modified':False})
    print('SSD09 safely ejected. 188 paths checked, 15 files read back.',flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--deploy', action='store_true')
    options = parser.parse_args()
    os.umask(0o077)
    if options.deploy:
        deploy()
    else:
        inputs()
        print('Verified field SSD09 bounded file exercise and menu locally. No device opened.')
