"""Get the entire official UniversalMac 26C91 IPSW for Apple's macOS installer.

The prior loader used only individual restore members. Apple's installer needs the
complete original archive. Resume only a fully verified prefix of a private file.
"""
import concurrent.futures
import fcntl
import hashlib
import json
import os
import shutil
import sys
import time
import zipfile

import denali_26c91_images as src
from denali_26c91_images import URL,BASE,CHUNK,SIZE,VERSION,BUILD,private
from r0 import require
from sources import ROOT

WORK=ROOT/'build/yoga-26C91'
DISK=WORK/URL.rsplit('/',1)[-1]
DIGEST='92b0957141a4685d6beed7c9b8c58b2384ca18c28c3bac627b0aa9e0c45845e8'
RECOVERY='960faf94fb051ae7c485aa45ccf1f3874ab2a1df2bb406394e5b87c5ee58cbfa'
MEMBERS='cd429265a33c59e94c9a5fcbd7721da96c9718b71f266e758cda7f1ca8c6e277'
STAGE=DISK.with_suffix('.ipsw.partial')
LEDGER=WORK/'progress.jsonl'
MIB=1<<20


def sha(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f,'sha256').hexdigest()


def check(path=DISK):
    require(private(path).st_size==SIZE and sha(path)==DIGEST,'full IPSW hash mismatch')
    with zipfile.ZipFile(path) as z:
        require(z.namelist().count('BuildManifest.plist')==1 and
                hashlib.sha256(z.read('BuildManifest.plist')).hexdigest()==src.PLIST,'different Apple manifest')


def cache():
    directory=BASE/'recovery'
    index=directory/'recovery-members.json'
    if not index.exists():
        return b'',None
    require(sha(index)==MEMBERS,'component metadata')
    item=json.loads(index.read_text())['BaseSystem']
    archive=directory/item['path']
    if not archive.exists():
        return b'',None
    require(private(archive).st_size==item['bytes'] and sha(archive)==RECOVERY,'different BaseSystem')
    start=src.start(item)
    require(item['offset']==0 and start==51,'first ZIP entry')
    return src.part(0,start),archive


def resume(fd,ledger):
    count=0
    for line in ledger:
        pos,length,digest=json.loads(line)
        require(pos==count<SIZE and length==min(CHUNK,SIZE-pos),'unexpected ledger')
        block=fd.read(length)
        require(len(block)==length and hashlib.sha256(block).hexdigest()==digest,'unexpected prefix')
        count+=length
    require(count<=os.fstat(fd.fileno()).st_size<=SIZE,'partial size')
    return count


def download():
    if (BASE/'denali-restore.json').exists():
        src.index()
    if os.path.lexists(DISK):
        check()
        return
    if os.path.lexists(STAGE) and private(STAGE).st_size==SIZE:
        # An interruption can leave the verified file chmod'ed but not yet renamed.
        check(STAGE)
        STAGE.chmod(0o400)
        STAGE.rename(DISK)
        print('Verified complete staged IPSW',DIGEST,flush=True)
        return
    if not os.path.lexists(STAGE):
        require(not os.path.lexists(LEDGER),'unpaired ledger')
        with STAGE.open('xb'): pass
        with LEDGER.open('x'): pass
    require(private(STAGE) and private(LEDGER),'private files')
    header,archive=cache()
    cached=archive.open('rb') if archive else None
    end=len(header)+private(archive).st_size if archive else 0
    def read(pos):
        n=min(CHUNK,SIZE-pos)
        if pos+n<=end:
            at=max(pos,len(header))
            return header[pos:]+os.pread(cached.fileno(),n-(at-pos),at-len(header))
        return src.part(pos,n)
    with STAGE.open('r+b') as fd,LEDGER.open('a+') as ledger:
        ledger.seek(0)
        pos=resume(fd,ledger)
        print('Apple IPSW',VERSION,BUILD,'resume',pos,'bytes',SIZE,flush=True)
        pending=[]
        def persist():
            fd.flush()
            os.fsync(fd.fileno())
            ledger.writelines(pending)
            ledger.flush()
            os.fsync(ledger.fileno())
            pending.clear()
        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
            try:
                for data in pool.map(read,range(pos,SIZE,CHUNK),buffersize=24):
                    require(len(data)==min(CHUNK,SIZE-pos) and fd.tell()==pos,'chunk extent')
                    require(shutil.disk_usage(WORK).free>3<<30,'need working space')
                    require(fd.write(data)==len(data),'short write')
                    pending.append(json.dumps([pos,len(data),hashlib.sha256(data).hexdigest()])+'\n')
                    pos+=len(data)
                    if not pos%(128*MIB) or pos==SIZE:
                        persist()
                        print(pos,'/',SIZE,'bytes',int(time.time()),flush=True)
            finally:
                persist()
        if cached:cached.close()
    check(STAGE)
    require(not os.path.lexists(DISK),'destination changed')
    STAGE.chmod(0o400)
    STAGE.rename(DISK)
    print('Verified Apple IPSW and matching manifest',DIGEST,flush=True)


if __name__=='__main__':
    os.umask(0o077)
    require(os.geteuid() and sys.argv[1:]==['--download'],'owner --download only')
    WORK.mkdir(parents=True,exist_ok=True)
    require(WORK.resolve()==WORK and WORK.stat().st_uid==os.geteuid() and
            not WORK.stat().st_mode & 0o077,'unexpected private cache')
    with (WORK/'download.lock').open('a') as lock:
        fcntl.flock(lock.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)
        download()
