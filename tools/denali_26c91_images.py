"""Acquire fixed Apple 26C91 restore members as regular private files. No attach or boot."""
import concurrent.futures
import hashlib
import http.client
import json
import os
import plistlib
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request
import zlib
from pathlib import Path

from r0 import require, sha
from sources import ROOT

VERSION, BUILD = '27.3.1','26C91'
BASE = ROOT/'build/ipsw'/BUILD
URL = 'https://updates.cdn-apple.com/2026FallFCS/b4fd2908-58c9-4027-b19b-0a631089ba22/UniversalMac_27.3.1_26C91_Restore.ipsw'
SIZE = 25731481818
INDEX = 'c15069fabfc0b8f879fdcece214c1c86545e1b4bc2477330b47a9c4670af8c31'
PLIST = 'c041140b13e70c8619aa6cddd5ec73adc9bcae198af2b1c9c48527b915fe2182'
GIB = 1<<30
CHUNK = 4<<20
SYSTEM = 'Cryptex1,SystemOS'
APP = 'Cryptex1,AppOS'
LABELS = {SYSTEM:'SystemOS','OS':'OS',APP:'App'}


def private(path):
    meta=path.lstat()
    require(path.resolve(strict=True)==path and stat.S_ISREG(meta.st_mode) and meta.st_nlink==1 and
            meta.st_uid==os.getuid(), 'unexpected path or owner')
    return meta


def index():
    require(os.geteuid() and BASE.resolve(strict=True)==BASE and
            sha(BASE/'denali-restore.json')==INDEX and sha(BASE/'BuildManifest.plist')==PLIST,
            'need the official matching BuildManifest and member index')
    source=json.loads((BASE/'denali-restore.json').read_bytes())
    require((source['version'],source['build'],source['source'],source['size'])==(VERSION,BUILD,URL,SIZE),
            'mixed release')
    return source['components']


def part(start,length):
    end=start+length-1
    # The recoveryOS BaseSystem local ZIP header begins at byte zero.
    require(start>=0 and end<SIZE and 0<length<=CHUNK, 'out of bounds')
    headers={'Range':f'bytes={start}-{end}','Accept-Encoding':'identity'}
    for attempt in range(7):
        try:
            req=urllib.request.Request(URL, headers=headers)
            with urllib.request.urlopen(req,timeout=48) as r:
                require(r.status==206 and r.geturl()==URL and
                        r.headers.get('Content-Range')==f'bytes {start}-{end}/{SIZE}', 'wrong Apple CDN interval')
                data=r.read(length+1)
                if len(data)!=length:
                    raise OSError('short range')
                return data
        except (OSError, http.client.HTTPException):
            if attempt==6:
                raise
            time.sleep(min(12,2**attempt))


def start(item):
    name=item['path'].encode('ascii')
    length=item['bytes']
    require(item['method']==0 and item['compressed']==length and b'/' not in name and name.endswith(b'.dmg.aea'),
            'wrong package')
    if item['offset']==0 and name==b'022-22616-092.dmg.aea' and length==1308622848:
        hdr=struct.pack('<4sHHHHHIIIHH',b'PK\x03\x04',20,0,0,19744,13865,int(item['crc32'],16),
                        length,length,len(name),0)+name
    else:
        hdr=struct.pack('<4sHHHHHIIIHH',b'PK\x03\x04',45,0,0,19744,13865,int(item['crc32'],16),
                        0xffffffff,0xffffffff,len(name),20)+name+struct.pack('<HHQQ',1,16,length,length)
    require(part(item['offset'],len(hdr)+4)==hdr+b'AEA1','other ZIP header')
    return item['offset']+len(hdr)


def fetch(item,spool):
    base=start(item)
    length=item['bytes']
    path=spool/item['path']
    offsets=range(0,length,CHUNK)
    done=0
    with path.open('xb',buffering=0) as fd:
        def one(pos):
            n=min(CHUNK,length-pos)
            data=part(base+pos,n)
            require(os.pwrite(fd.fileno(),data,pos)==n, 'short cache write')
            return n
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            for n in pool.map(one,offsets,buffersize=14):
                done+=n
                if not done%(128<<20) or done==length:
                    print('Apple restore',item['path'],done,'/',length,flush=True)
                    require(shutil.disk_usage(spool).free>4*GIB,'insufficient workspace')
        os.fsync(fd.fileno())
    crc=0
    fingerprint=hashlib.sha256()
    require(private(path).st_size==length and done==length,'short member')
    with path.open('rb') as f:
        for block in iter(lambda:f.read(CHUNK), b''):
            crc=zlib.crc32(block,crc)
            fingerprint.update(block)
    require(f'{crc:08x}'==item['crc32'], 'archive CRC mismatch')
    print('Archive complete',fingerprint.hexdigest(),flush=True)
    return path


def apple_image(*args):
    data=subprocess.run(['/usr/sbin/diskutil','image',*args],check=True,capture_output=True,
                        stdin=subprocess.DEVNULL,timeout=1200)
    return plistlib.loads(data.stdout)


def verify(path,item):
    length=private(path).st_size
    h=hashlib.sha384()
    fingerprint=hashlib.sha256()
    with path.open('rb') as inp:
        for data in iter(lambda:inp.read(CHUNK),b''):
            h.update(data)
            fingerprint.update(data)
    require(h.hexdigest()==item['sha384'] and length>0 and length%4096==0,
            'image differs from Apple Erase manifest')
    return {'bytes':length,'sha384':h.hexdigest(),'sha256':fingerprint.hexdigest()}


def acquire(key):
    source=index()[key]
    if key==APP:
        return verify(BASE/source['path'],source)
    dest=BASE/(LABELS[key]+'.raw.dmg')
    if not os.path.lexists(dest):
        require(shutil.disk_usage(BASE).free>source['bytes']+(4 if key==SYSTEM else 16)*GIB+4*GIB,
                'insufficient room for archive and image')
        with tempfile.TemporaryDirectory(prefix='apple-',dir=BASE) as name:
            tmp=Path(name)
            stored=fetch(source,tmp)
            info=apple_image('info','--plist','--stdinpassphrase',stored)
            size=info['Size Info']['Total Bytes']
            require(info['Image Format']=='RAW' and size==info['Size Info']['Sector Count']*512 and
                    size%4096==0 and source['bytes']<size<=2*source['bytes'] and
                    shutil.disk_usage(BASE).free>size+4*GIB,'wrong size or insufficient workspace')
            stage=tmp/dest.name
            result=apple_image('create','from','--format','RAW','--plist','--stdinpassphrase',stored,stage)
            require(Path(result['image-path'])==stage and private(stage).st_size==size,'wrong destination')
            verify(stage,source)
            stage.chmod(0o400)
            os.link(stage,dest)
            stage.unlink()
    return verify(dest,source)


if __name__=='__main__':
    os.umask(0o077)
    require(len(sys.argv)==2 and sys.argv[1] in LABELS.values(), 'use App, SystemOS or OS')
    print(sys.argv[1],acquire({v:k for k,v in LABELS.items()}[sys.argv[1]]))
