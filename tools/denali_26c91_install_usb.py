"""Publish the manual Surface installer and a separate internal-root rescue entry to the bound USB."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import tomllib

import denali_26c91_disk_boot as boot
import denali_26c91_transfer_readback as reader
from denali_26c91_disk_boot import esp,install
from denali_26c91_transfer_readback import require,sha,store,t,usb
from sources import ROOT

KIT=boot.WORK/'system-xmbxmmbf'
BUNDLE='b6965cb868498b5791de2d928b85665967020d70b7ff2edb5da18d895bb74f80'
SWITCH=usb.MenuSwitch('ssd-install',188)
PAYLOAD=t.prior.bundle.PAYLOAD
OVERLAY=KIT/'overlay'
RECEIPT=KIT/'usb-readback.json'
TRIAL=t.prior.WORK/'usb-readback.json'
TRANSFER=17504578160


def menu():
    text=f'''version = 1
[boot]
timeout = -1
default = "cpu-features"
[kits]
autoload = false
[[driver]]
path = "Payloads/{boot.DRIVER}"

[[entry]]
id = "ssd-install"
title = "SSD10 - ERASE Samsung and install macOS 27.3.1"
type = "efi"
path = "Payloads/{install.OUT}"
args = "{install.INSTALL}"
confirm = "Erase ALL internal Samsung data and install 27.3.1? Keep USB and AC connected."

[[entry]]
id = "ssd-audit"
title = "SSD10 - Verify installed SSD only"
type = "efi"
path = "Payloads/{install.OUT}"
args = "{install.AUDIT}"

{boot.entry()}
[[entry]]
id = "cpu-features"
title = "CPU features - read-only EFI"
type = "efi"
path = "Payloads/CpuFeatures.efi"
'''
    cfg=tomllib.loads(text)
    write,read,rescue,default=cfg['entry']
    require(write['confirm'] and write['args']==install.INSTALL and read['args']==install.AUDIT and
            write['path']==read['path'] and cfg['boot']=={'timeout':-1,'default':default['id']} and
            default['id']=='cpu-features' and cfg['kits']=={'autoload':False} and
            rescue==tomllib.loads(boot.internal())['entry'][0] and text.count(install.INSTALL)==1,
            'unexpected install menu')
    return text.encode('ascii')


def inputs():
    require(os.geteuid() and KIT.resolve(strict=True)==KIT and KIT.stat().st_uid==os.getuid() and
            sha(KIT/'bundle.json')==BUNDLE and sha(TRIAL)==t.live.RAW,'unexpected bundle or trial')
    meta=json.loads((KIT/'bundle.json').read_bytes())
    root=esp.load(KIT)
    files,v=boot.boot_files()
    files.update({name:KIT/name for name in (boot.DRIVER,boot.TREE,install.OUT)})
    require(meta['files']=={name:sha(p) for name,p in files.items()} and len(files)==7 and
            sha(KIT/'DarwinBoot.c')==meta['source'] and meta['kernel_sha256']==v['native_sha256'] and
            meta['esp']==sha(KIT/'esp.json') and sha(KIT/'unixnu.toml')==meta['disk_menu'] and
            (KIT/'unixnu.toml').read_text()==boot.internal() and root['system_menu']==tomllib.loads(boot.internal()) and
            all(root['contents_sha256'][esp.PAYLOAD+k]==meta['files'][k] for k in files if k!=install.OUT),
            'disk and recovery boot inputs differ')
    hashes={PAYLOAD+k:h for k,h in meta['files'].items()}
    hashes.update({usb.ACTIVE:hashlib.sha256(menu()).hexdigest(),esp.PACKAGE:root['sha256']})
    before=json.loads(TRIAL.read_bytes())
    old=before['expected_all_sha256']
    active=before['read_only_remount_sha256']
    require(len(old)==SWITCH.prior_count and len(active)==15 and active.items()<=old.items() and
            active[esp.BOOT_FILE]==esp.BOOT_SHA and active[PAYLOAD+'CpuFeatures.efi'] and
            len(hashes)==9 and set(old)&set(hashes)=={usb.ACTIVE} and
            SWITCH.backup not in old and SWITCH.pending not in old,'unexpected SSD09 rollback set')
    return old,active,hashes,{PAYLOAD+k:p for k,p in files.items()}|{esp.PACKAGE:KIT/esp.PACKAGE}


def prepare():
    _,_,new,data=inputs()
    OVERLAY.mkdir(exist_ok=True)
    require(OVERLAY.resolve(strict=True)==OVERLAY,'overlay path')
    for name,digest in new.items():
        p=OVERLAY/name
        p.parent.mkdir(parents=True,exist_ok=True)
        require(p.parent.resolve(strict=True)==p.parent,'parent redirected')
        if not os.path.lexists(p):
            with p.open('xb') as dest:
                if name==usb.ACTIVE:
                    dest.write(menu())
                else:
                    with data[name].open('rb') as src:
                        shutil.copyfileobj(src,dest,2<<20)
        require(t.private(p) and sha(p)==digest,'replaced boot input')
    usb.verify(OVERLAY,new,OVERLAY.stat().st_dev)
    print('Manual install, audit and external loader prepared.',new[usb.ACTIVE],flush=True)


def transfer_record(conn,files,active):
    record=t.WORK/f'readback-{conn.stem}.json'
    copy=t.WORK/f'copy-{conn.stem}.json'
    digests={k:v['sha256'] for k,v in files.items()}
    require(json.loads(copy.read_bytes())=={'transfer':t.INDEX,'field':t.FIELD,'attachment_sha256':sha(conn),
            'preflight_sha256':active,'copied':digests,'bytes':TRANSFER,'menu_switched':False} and
            json.loads(record.read_bytes())=={'copy_sha256':sha(copy),'attachment_sha256':sha(conn),
            'chunk_count':8350,'verified_sha256':digests,'bytes':TRANSFER,'menu_sha256':active[usb.ACTIVE],
            'read_only':True,'menu_switched':False,'surface_install':False},'same-session readback required')
    return record


def deploy():
    old,active,new,_=inputs()
    require(not os.path.lexists(RECEIPT),'already deployed')
    usb.verify(OVERLAY,new,OVERLAY.stat().st_dev)
    files,_,_=t.objects()
    whole,part,conn,guard=t.connect()
    record=transfer_record(conn,files,active)
    t.idle()
    dev=usb.mounted(whole,part,False)
    t.prior.inventory(old,dev)
    require(t.check_set(files,dev,True)==TRANSFER and
            shutil.disk_usage(usb.MOUNT).free>sum((OVERLAY/k).stat().st_size for k in new)+(64<<20),
            'missing objects or low free space')
    usb.preflight(usb.MOUNT,dev,active,new,SWITCH)
    original=(usb.MOUNT/usb.ACTIVE).read_bytes()
    local=KIT/Path(SWITCH.backup).name
    if not os.path.lexists(local):
        with local.open('xb') as f:
            f.write(original)
            f.flush()
            os.fsync(f.fileno())
    require(t.private(local) and sha(local)==active[usb.ACTIVE],'wrong menu backup')
    guard()
    dev=reader.switch(whole,part,guard,True)
    require(t.check_set(files,dev,True)==TRANSFER,'transfer changed')
    print('SSD09 retained. Writing installer and recovery files. Menu last.',flush=True)
    checked=usb.stage(usb.MOUNT,dev,OVERLAY,active,new,original,SWITCH)
    require(checked==active|new|{SWITCH.backup:active[usb.ACTIVE]} and len(checked)==24,'menu stage failed')
    print('Remounting read-only for final boot file comparison.',flush=True)
    dev=reader.switch(whole,part,guard,False)
    intended=old|checked
    t.prior.inventory(intended,dev)
    usb.verify(usb.MOUNT,checked,dev)
    require(len(intended)==197 and t.check_set(files,dev,True)==TRANSFER and
            not os.path.lexists(usb.MOUNT/SWITCH.pending) and
            (usb.MOUNT/SWITCH.backup).read_bytes()==original and (usb.MOUNT/usb.ACTIVE).read_bytes()==menu(),
            'readback failed')
    guard()
    require(usb.mounted(whole,part,False)==dev and transfer_record(conn,files,active)==record,'USB changed')
    reader.release('eject',whole,guard)
    require(not os.path.ismount(usb.MOUNT),'still mounted')
    store(RECEIPT,{'bundle_sha256':BUNDLE,'attachment_sha256':sha(conn),'readback_sha256':sha(record),
                   'original_sha256':active,'read_only_remount_sha256':checked,'expected_all_sha256':intended,
                   'transfer_bytes':TRANSFER,'usb_ejected':True,'surface_install':False,'internal_boot':False})
    print('SSD10 USB ejected. Awaiting the Surface install.',flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    group=parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--prepare',action='store_true')
    group.add_argument('--deploy',action='store_true')
    args=parser.parse_args()
    os.umask(0o077)
    if args.prepare:
        prepare()
    else:
        with (t.WORK/'copy.lock').open('a') as lock:
            fcntl.flock(lock.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)
            deploy()
