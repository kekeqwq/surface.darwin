"""Read back all 26C91 transfer files on the same SanDisk after a normal read-only remount."""
import argparse
import fcntl
import hashlib
import json
import os
import subprocess
import time

import denali_26c91_transfer as t
from denali_26c91_transfer import WORK,usb,sha,require,store


def release(action,device,guard):
    require(action in ('unmount','eject'),'no other media actions')
    for _ in range(6):
        guard()
        r=subprocess.run(['/usr/sbin/diskutil',action,device],timeout=60)
        if not r.returncode:
            return
    raise RuntimeError('manual inspection required, no forced unmount')


def switch(whole,part,guard,writable):
    guard()
    info=usb.identify(whole,part)
    if info.get('MountPoint'):
        usb.mounted(whole,part,info['WritableVolume'])
        if info['WritableVolume'] is writable:
            return usb.MOUNT.stat().st_dev
        release('unmount',part,guard)
    guard()
    print(usb.disk('mount',*(() if writable else ('readOnly',)),part).decode().strip(),flush=True)
    # Disk Arbitration may return from mount before the FAT volume UUID
    # reappears in the physical disk list. Keep the full identity checks,
    # and poll until the UUID is visible again before running guard().
    deadline = time.time() + 60
    while True:
        try:
            if usb.find_target() == (whole, part):
                break
        except Exception:
            pass
        require(time.time() < deadline, 'FAT volume UUID did not reappear after mount')
        time.sleep(0.5)
    guard()
    return usb.mounted(whole,part,writable)


def readback():
    files,_,chunks=t.objects()
    whole,part,conn,guard=t.connect()
    copy=WORK/f'copy-{conn.stem}.json'
    record=WORK/f'readback-{conn.stem}.json'
    saved=json.loads(copy.read_bytes())
    before=json.loads((t.prior.WORK/'usb-readback.json').read_bytes())['read_only_remount_sha256']
    require(saved=={'transfer':t.INDEX,'field':t.FIELD,'attachment_sha256':sha(conn),'preflight_sha256':before,
            'copied':{k:v['sha256'] for k,v in files.items()},'bytes':17504578160,'menu_switched':False}
            and not os.path.lexists(record),'unexpected copy transaction')
    dev=switch(whole,part,guard,False)
    require(t.check_set(files,dev,True)==saved['bytes'],'missing data')
    usb.verify(usb.MOUNT,before,dev)
    verified={}
    count=0
    for name,row in files.items():
        path=t.DEST/name
        info=t.checked(path,dev)
        digest=hashlib.sha256()
        with path.open('rb') as f:
            require(os.path.samestat(os.fstat(f.fileno()),info),'media changed')
            for i,pos in enumerate(range(0,row['length'],t.pack.CHUNK)):
                n=min(t.pack.CHUNK,row['length']-pos)
                data=f.read(n)
                require(len(data)==n,'short USB read')
                if name!=t.pack.INDEX_NAME:
                    at=32*(row['chunk_start']+i)
                    require(hashlib.sha256(data).digest()==chunks[at:at+32],f'bad USB chunk {name} {i}')
                    count+=1
                digest.update(data)
            require(not f.read(1) and digest.hexdigest()==row['sha256'],'wrong file or length')
        verified[name]=digest.hexdigest()
        t.folder(dev)
        print('Read-only',name,row['length'],int(time.time()),flush=True)
    guard()
    require(usb.mounted(whole,part,False)==dev and verified==saved['copied'] and count==8350 and
            t.check_set(files,dev,True)==saved['bytes'],'drive changed')
    store(record,{'copy_sha256':sha(copy),'attachment_sha256':sha(conn),'chunk_count':count,
            'verified_sha256':verified,'bytes':saved['bytes'],'menu_sha256':before[usb.ACTIVE],
            'read_only':True,'menu_switched':False,'surface_install':False})
    print('All 24 objects and 8350 chunks checked. SanDisk remains read-only.',flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    parser.add_argument('--verify',action='store_true',required=True)
    parser.parse_args()
    os.umask(0o077)
    with (WORK/'copy.lock').open('a') as lock:
        fcntl.flock(lock.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)
        readback()
