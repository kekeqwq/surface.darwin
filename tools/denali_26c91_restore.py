"""Finish the 26C91 OS transfer and check each raw image before any installation.
All filesystem operations are in the private build directory. Never mount an image.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import tempfile
import zlib

import denali_26c91_images as src
import denali_26c91_profile as abi
from denali_26c91_images import BASE, GIB, CHUNK, private, verify
from r0 import require, sha, toml


def export_os():
    item=src.index()['OS']
    profile=toml(abi.load(BASE,'profile.toml'))
    require(profile['ipsw']['url']==src.URL and profile['ipsw']['build']==src.BUILD,'other release')
    expected=profile['root']['os_image_sha256']
    dest=BASE/'OS.raw.dmg'
    cache=BASE/'OS-archive'
    archive=cache/item['path']
    if os.path.lexists(dest):
        observed=verify(dest,item)
        require(observed['sha256']==expected,'wrong existing OS')
        return observed
    log=BASE/'OS-fetch.log'
    private(log)
    done=re.findall('^Archive complete ([a-f0-9]{64})$',log.read_text(),re.M)
    before=private(archive)
    require(len(done)==1 and cache.resolve()==cache and before.st_size==item['bytes'] and
            set(cache.iterdir())=={archive}, 'incomplete or ambiguous download')
    h=hashlib.sha256()
    crc=0
    with archive.open('rb') as f:
        for block in iter(lambda:f.read(CHUNK),b''):
            h.update(block)
            crc=zlib.crc32(block,crc)
    require(h.hexdigest()==done[0] and f'{crc:08x}'==item['crc32'], 'bad archive')
    info=src.apple_image('info','--plist','--stdinpassphrase',archive)
    size=info['Size Info']['Total Bytes']
    print('Apple OS image bytes',size,flush=True)
    require(info['Image Format']=='RAW' and size==info['Size Info']['Sector Count']*512 and
            size%4096==0 and item['bytes']<size<=2*item['bytes'] and
            shutil.disk_usage(BASE).free>size+2*GIB,'unexpected type, size or available space')
    with tempfile.TemporaryDirectory(dir=BASE,prefix='system-export-') as name:
        stage=Path(name)/dest.name
        result=src.apple_image('create','from','--format','RAW','--plist','--stdinpassphrase',archive,stage)
        require(Path(result['image-path'])==stage and private(stage).st_size==size,'wrong output')
        stats=verify(stage,item)
        require(stats['sha256']==expected, 'profile mismatch')
        stage.chmod(0o400)
        with stage.open('rb') as f:
            os.fsync(f.fileno())
        os.link(stage,dest)
        stage.unlink()
    current=private(archive)
    require(os.path.samestat(before,current) and current.st_mtime_ns==before.st_mtime_ns and
            current.st_size==before.st_size and private(dest).st_size==size,'different files')
    # The downloaded archive member is disposable only after both hashes match.
    archive.unlink()
    cache.rmdir()
    return stats


if __name__=='__main__':
    os.umask(0o077)
    require(os.geteuid()!=0,'private user workspace')
    print(json.dumps(export_os(),indent=2))
