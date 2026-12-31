"""Copy only the indexed 26C91 objects into DENALI91 on the known SanDisk. No raw disk I/O."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import plistlib
import shutil
import stat
import subprocess
import time

import denali_26c91_native_live as live
import denali_26c91_native_usb as prior
import denali_26c91_pack as pack
from denali_26c91_images import private
from denali_counts_usb import identify as original_port, nodes
from denali_protection_usb import binding, idle, store
from denali_26c91_native_usb import usb
from r0 import require, sha
from sources import ROOT

WORK=ROOT/'build/c91-transfer-acvbsH9a'
FIELD='7927b1c2b0e994919091611e624954c03022582017e2cb757a8998eb7e6e9f87'
INDEX='ab9eff485842285065ba57d9a20ed6897d0884146bae8e0e7081cd8d69a2c2c2'
DEST=usb.MOUNT/pack.SUBDIR


def predecessor():
    path,=prior.WORK.glob('attachment-*.json')
    require(sha(live.OUTPUT)==FIELD and sha(live.receipt.OUTPUT)==live.USB and
            sha(prior.WORK/'usb-readback.json')==live.RAW and
            sha(path)==json.loads(live.receipt.OUTPUT.read_bytes())['attachment']['attachment_sha256'],
            'wrong SSD09 evidence')
    return json.loads(path.read_bytes())|{'identity':prior.predecessor()['identity']}


def objects():
    require(sha(pack.PARTS)==INDEX and WORK.resolve(strict=True)==WORK and WORK.stat().st_uid==os.geteuid(),
            'wrong index or work directory')
    doc=json.loads(pack.PARTS.read_bytes())
    _,rows,src=pack.objects()
    files=doc['files']
    require(rows.keys()==files.keys() and all(v.items()<=files[k].items() for k,v in rows.items())
            and doc['chunk_bytes']==pack.CHUNK and doc['fat32_directory']=='DENALI91'
            and doc['index']['name']==pack.INDEX_NAME and doc['usb_bytes']==17504578160,'wrong transfer set')
    name=pack.INDEX_NAME
    src[name]=pack.INDEX/name
    require(private(src[name]).st_size==doc['index']['length'] and sha(src[name])==doc['index']['sha256'],
            'wrong chunk index')
    chunks=src[name].read_bytes()
    layout=files.pop(pack.LAYOUT)
    files[pack.LAYOUT]=layout
    files[name]=dict(doc['index'],offset=0)
    require(len(files)==len(src)==24 and len(chunks)==267200,'unexpected object count')
    return files,src,chunks


def checked(path,dev):
    meta=path.lstat()
    require(meta.st_dev==dev and path.resolve(strict=True)==path and stat.S_ISREG(meta.st_mode),
            'wrong file or mount')
    return meta


def folder(dev):
    require(os.path.ismount(usb.MOUNT) and usb.MOUNT.stat().st_dev==dev and DEST.resolve(strict=True)==DEST
            and DEST.is_dir() and DEST.stat().st_dev==dev,'USB path changed')


def pending(name):
    return DEST/(name+'.new')


def check_set(files,dev,complete=False):
    folder(dev)
    have=0
    names=set()
    for name,row in files.items():
        path=DEST/name
        tmp=pending(name)
        yes=os.path.lexists(path)
        partial=os.path.lexists(tmp)
        require(not (yes and partial) and (yes or not complete),'missing or ambiguous '+name)
        if yes or partial:
            p=path if yes else tmp
            count=checked(p,dev).st_size
            require(count==row['length'] if yes else count<=row['length'],'wrong size '+name)
            names.add(p.name)
            have+=count
    # macOS may create an AppleDouble provenance sidecar on FAT.
    listed=set(os.listdir(DEST))
    require(names<=listed,'missing part')
    for name in listed-names:
        side=DEST/name
        require(name.startswith('._') and name[2:] in names and checked(side,dev).st_size<=65536 and
                side.read_bytes().startswith(bytes.fromhex('0005160700020000')),'foreign transfer file')
    return have


def copy_file(name,row,path,chunks,dev,guard):
    out=DEST/name
    tmp=pending(name)
    folder(dev)
    size=row['length']
    if os.path.lexists(out):
        with out.open('rb') as already:
            require(checked(out,dev).st_size==size and os.path.samestat(checked(out,dev),os.fstat(already.fileno()))
                    and hashlib.file_digest(already,'sha256').hexdigest()==row['sha256'],'other existing object')
        print('Verified complete',name,size,flush=True)
        return
    before=private(path)
    digest=hashlib.sha256()
    prefix=checked(tmp,dev) if os.path.lexists(tmp) else None
    present=prefix.st_size if prefix else 0
    require(present<=size,'excess prefix')
    with path.open('rb') as inp, tmp.open('r+b' if prefix else 'x+b',buffering=0) as f:
        meta=os.fstat(f.fileno())
        require(os.path.samestat(os.fstat(inp.fileno()),before) and os.path.samestat(meta,checked(tmp,dev))
                and meta.st_size==present and (prefix is None or os.path.samestat(meta,prefix)),'file changed')
        inp.seek(row['offset'])
        for i,pos in enumerate(range(0,size,pack.CHUNK)):
            n=min(pack.CHUNK,size-pos)
            data=inp.read(n)
            require(len(data)==n,'short source')
            if name!=pack.INDEX_NAME:
                at=32*(row['chunk_start']+i)
                require(hashlib.sha256(data).digest()==chunks[at:at+32],'changed source chunk')
            digest.update(data)
            prior_bytes=min(n,max(0,present-pos))
            if prior_bytes:
                require(f.read(prior_bytes)==data[:prior_bytes],'different existing prefix')
            if prior_bytes<n:
                require(f.write(data[prior_bytes:])==n-prior_bytes,'short write')
            if (pos+n)%(256<<20)==0:
                folder(dev)
                # Compare the live descriptor with the path at each checkpoint. FAT
                # may renumber a file even after a buffered write has completed.
                here=os.fstat(f.fileno())
                current_path=checked(tmp,dev)
                require(os.path.samestat(here,current_path) and here.st_size==max(present,pos+n),
                        f'file checkpoint {name}: {here.st_size}, {present}, {pos+n}, {here.st_ino}, {current_path.st_ino}')
                print(name,(pos+n)>>20,'MiB',int(time.time()),flush=True)
        require(digest.hexdigest()==row['sha256'] and f.tell()==size,'transfer digest')
        f.flush()
        os.fsync(f.fileno())
        after=private(path)
        require(os.path.samestat(before,after) and before.st_mtime_ns==after.st_mtime_ns,'source changed')
        meta=os.fstat(f.fileno())
        require(os.path.samestat(meta,checked(tmp,dev)) and meta.st_size==size,
                f'flushed descriptor {name}: {meta.st_size}, {size}, {meta.st_ino}, {checked(tmp,dev).st_ino}')
    guard()
    folder(dev)
    require(not os.path.lexists(out) and os.path.samestat(meta,checked(tmp,dev)),'changed destination')
    tmp.rename(out)
    print('Staged',name,size,int(time.time()),flush=True)


def current(whole, part, before):
    """Use the same Cruzer on either of its two previously recorded ports."""
    info = usb.identify(whole, part)
    require(info['Size'] == 30764171264 and info['Internal'] is False and info['Ejectable'] is True and
            info['RemovableMedia'] is True and info['WritableMedia'] is True, 'wrong removable partition')
    roots = plistlib.loads(subprocess.check_output(
        ['/usr/sbin/ioreg', '-a', '-l', '-r', '-n', 'Cruzer Force', '-p', 'IOService'], timeout=12))
    require(len(roots) == 1, 'Cruzer Force absent or ambiguous')
    if roots[0].get('locationID') != before['identity']['locationID']:
        return binding(roots, before, whole, part)
    # The first port has its own pinned serial, topology and fresh-session checks.
    record = original_port(roots, before, whole, part)
    interface, = [n['IORegistryEntryID'] for n in nodes(roots[0]) if n['IOObjectClass']=='IOUSBHostInterface']
    ids = [record['entry'], *record['media_ids'], interface]
    require(type(interface) is int and interface > 0 and len(set(ids)) == 4 and
            not set(ids).intersection([before['entry'], *before['media_ids'], before['interface']]),
            'reused USB instance')
    return record | {'interface':interface, 'locationID':roots[0]['locationID']}


def connect():
    before=predecessor()
    whole,part=usb.find_target()
    now=current(whole,part,before)
    path=WORK/f'attachment-{now["session"]}.json'
    if not os.path.lexists(path):
        store(path,now)
    pin=sha(path)
    require(json.loads(path.read_bytes())==now,'wrong session')

    def guard():
        require(sha(path)==pin and current(whole,part,before)==now,'SanDisk changed')
    return whole,part,path,guard


def transfer():
    files,src,chunks=objects()
    whole,part,conn,guard=connect()
    dev=usb.mounted(whole,part,True)
    receipt=json.loads((prior.WORK/'usb-readback.json').read_bytes())
    old=receipt['read_only_remount_sha256']
    require(len(old)==15 and len(receipt['expected_all_sha256'])==188,'wrong predecessor')
    idle()
    prior.inventory(receipt['expected_all_sha256'],dev)
    print('Checking SSD09 boot and rollback files.',flush=True)
    usb.verify(usb.MOUNT,old,dev)
    guard()
    require(usb.MOUNT.stat().st_dev==dev,'mount changed')
    journal=WORK/'directory.json'
    if not os.path.lexists(journal):
        require(not os.path.lexists(DEST),'need unused transfer directory')
        store(journal,{'transfer':INDEX,'uuid':usb.UUID,'path':pack.SUBDIR})
    require(json.loads(journal.read_bytes())=={'transfer':INDEX,'uuid':usb.UUID,'path':pack.SUBDIR},
            'other transaction')
    if not os.path.lexists(DEST):
        DEST.mkdir()
    done=check_set(files,dev)
    require(shutil.disk_usage(DEST).free+done>17504578160+(512<<20),'space')
    print('Starting 26C91 from',done,'of 17504578160 bytes.',int(time.time()),flush=True)
    for name,row in files.items():
        copy_file(name,row,src[name],chunks,dev,guard)
    guard()
    require(check_set(files,dev,True)==17504578160 and sha(usb.MOUNT/usb.ACTIVE)==old[usb.ACTIVE],
            'incomplete staging or menu change')
    path=WORK/f'copy-{conn.stem}.json'
    result={'transfer':INDEX,'field':FIELD,'attachment_sha256':sha(conn),'preflight_sha256':old,
            'copied':{k:v['sha256'] for k,v in files.items()},'bytes':17504578160,'menu_switched':False}
    if not os.path.lexists(path):
        store(path,result)
    require(json.loads(path.read_bytes())==result,'other copy')
    print('Objects staged. Need read-only remount and complete readback.',flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    p.add_argument('--copy',action='store_true')
    args=p.parse_args()
    os.umask(0o077)
    if args.copy:
        with (WORK/'copy.lock').open('a') as lock:
            fcntl.flock(lock.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)
            transfer()
    else:
        print('Indexed inputs:',len(objects()[0]),'files. No device access.')
