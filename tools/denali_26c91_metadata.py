"""Collect the 26C91 restore manifest's volume metadata. Never install or personalize a volume."""
import hashlib
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace

import denali_26c91 as release
import volume_auth
from denali_26c91_images import BASE, SIZE, PLIST, URL, private
from r0 import require, sha
from sources import ROOT, check

FOLDER=BASE/'volume-metadata'
LABELS={'OS':('OS','SystemVolume',b'isys'),
        'SystemOS':('Cryptex1,SystemOS','Cryptex1,SystemVolume',b'cssy'),
        'App':('Cryptex1,AppOS','Cryptex1,AppVolume',b'casy'),
        'Canonical':('OS','Ap,SystemVolumeCanonicalMetadata',b'msys')}


def names(manifest,items):
    result={}
    for label,(key,component,tag) in LABELS.items():
        item=manifest[component]
        name='Firmware/'+items[key]['path']+('.mtree' if label=='Canonical' else '.root_hash')
        require(item['Info']['Path']==name and len(item['Digest'])==48 and item['Info']['Personalize'] is True,
                'unexpected volume metadata: '+label)
        result[label]=(name,tag,item['Digest'])
    return result


def checked(path,tag,digest):
    n=private(path).st_size
    require((tag==b'msys' and 32<<20<n<128<<20) or (tag!=b'msys' and n==229),'member size')
    raw=path.read_bytes()
    require(hashlib.sha384(raw).digest()==digest,'restore metadata digest')
    if tag!=b'msys':
        volume_auth.payload(raw,tag)
    else:
        # DER: SEQUENCE with IM4P, msys, version and a single pbze payload.
        header=b'\x30\x84'+(n-6).to_bytes(4,'big')+b'\x16\x04IM4P\x16\x04msys\x16\x010\x04\x84'
        require(raw.startswith(header+(n-len(header)-4).to_bytes(4,'big')+b'pbze'),'wrong canonical member')
    return {'sha256':hashlib.sha256(raw).hexdigest(),'manifest_sha384':digest.hex(),'bytes':n,'tag':tag.decode()}


def collect():
    sys.path.insert(0,str(check('core')/'scripts'))
    from unixnu.ipsw import Ipsw
    FOLDER.mkdir(exist_ok=True,mode=0o700)
    require(FOLDER.resolve()==FOLDER and FOLDER.stat().st_uid==os.getuid() and sha(BASE/'BuildManifest.plist')==PLIST,
            'wrong release or folder')
    ip=Ipsw(SimpleNamespace(board=release.profile(),out_root=ROOT/'build'),URL)
    try:
        require(ip.stream.size==SIZE and ip.cache==BASE and
                hashlib.sha256(ip.zip.read('BuildManifest.plist')).hexdigest()==PLIST,'wrong IPSW')
        for label,(name,tag,digest) in names(ip.identity['Manifest'],release.images.index()).items():
            info=ip.zip.getinfo(name)
            require(ip.zip.namelist().count(name)==1 and info.compress_type==8 and
                    0<info.compress_size<info.file_size<128<<20,'metadata ZIP entry')
            dest=FOLDER/Path(name).name
            if not os.path.lexists(dest):
                with tempfile.TemporaryDirectory(dir=FOLDER) as tmp:
                    stage=Path(tmp)/dest.name
                    with ip.zip.open(info) as reader,ip.stream.prefetch(ip.stream.tell(),info.compress_size,3):
                        with stage.open('xb') as out:
                            while block:=reader.read(1<<20):
                                out.write(block)
                            out.flush()
                            os.fsync(out.fileno())
                    checked(stage,tag,digest)
                    stage.chmod(0o400)
                    os.link(stage,dest)
            print(label,checked(dest,tag,digest)['sha256'],flush=True)
    finally:
        ip.zip.close()
        ip.stream.close()


if __name__=='__main__':
    os.umask(0o077)
    require(os.geteuid() and len(sys.argv)==1,'release metadata only')
    collect()
