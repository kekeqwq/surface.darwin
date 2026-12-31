"""Read back and eject SSD09 after Spotlight delayed the initial unmount. No file writes on media."""
import os
import json
import sys
import subprocess
from pathlib import Path
from denali_26c91_native_usb import (
    WORK,SWITCH,ROOT,inputs,predecessor,active_files,inventory,store,usb,current,sha,require)

LOG='6072295821b23b6689072787349d95256c6c4a4399be29a928e6212b1b9a52d6'
CONN='bc92f52ab46f38b65fb783d7ed6a5d6f70b8f107064c508740d7cbafe7312b3c'


def finish():
    a,=WORK.glob('attachment-*.json')
    local,=WORK.glob('ssd-r91-usb-prior-*/'+Path(SWITCH.backup).name)
    receipt=WORK/'usb-readback.json'
    require(sha(a)==CONN and sha(WORK/'deploy.log')==LOG and not os.path.lexists(receipt),'different stage')
    session=json.loads(a.read_bytes())
    old,new=inputs()
    active=active_files(old)
    prior=predecessor()
    whole,part=usb.find_target()

    def guard():
        require(current(whole,part,prior)==session and sha(a)==CONN,'different connection')

    def release(action,device,check):
        for retry in range(6):
            check()
            if subprocess.run(['/usr/sbin/diskutil',action,device],timeout=45).returncode==0:
                return
        raise RuntimeError('no forced unmount')

    guard()
    original=local.read_bytes()
    checked=active|new|{SWITCH.backup:old[usb.ACTIVE]}
    require(len(checked)==15 and sha(local)==old[usb.ACTIVE] and
            not os.path.lexists(usb.MOUNT/SWITCH.pending),'menu backup')
    dev=usb.mounted(whole,part,True)
    usb.verify(usb.MOUNT,{k:checked[k] for k in (*new,SWITCH.backup)},dev)
    print('Same SSD09 session. Verified stage and backup. No changes.',flush=True)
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


if __name__=='__main__':
    os.umask(0o077)
    require(len(sys.argv)==1,'no device arguments')
    finish()
