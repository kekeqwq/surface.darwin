"""Make the local 26C91 VerifiedRoot block manifests used by the Surface storage provider.
Prepare the original APFS bytes in place. No device operations, installation or boot claims.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
from uuid import UUID

import denali_26c91_files as inventory
import runtime
import volumes
from denali_26c91_images import BASE, private
from denali_protection_evidence import record
from r0 import require, sha
from sources import ROOT, check

EVIDENCE=ROOT/'evidence/denali-26c91-windows.json'
PREV='8bafd9c92abdc15eb2a38e2d6e0d668c9b9a91c9f6f774913d29abdc1c8f3922'
OUT=BASE/'surface-windows'
LABELS=('OS','SystemOS','App')
IMAGES=dict(zip(LABELS,('OS.raw.dmg','SystemOS.raw.dmg','141-78526-093.dmg'),strict=True))
TOOL='707d0a4d967c2e8ab381bf1cc7eb760ec72f348d450b187a2bffa47988379354'
VERIFY='ba0fa6ba818f51767ed064a4d1f0e385809d7308cc3a738dc29486ad39bd2a20'


def inputs():
    require(os.geteuid() and BASE.resolve(strict=True)==BASE and sha(inventory.OUT)==PREV and
            sha(inventory.EVIDENCE)==inventory.INPUT,'different release inputs')
    report=json.loads(inventory.OUT.read_bytes())
    require(tuple(report['volumes'])==LABELS and report['total_bytes']==17368612864 and
            report['volumes']['OS']['contents']['build']=='26C91','other release')
    return report['volumes']


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def describe(folder):
    volumes_in=inputs()
    headers={}
    anchors=set()
    reports={}
    for label,v in volumes_in.items():
        path=folder/label
        head=(path/'manifest.header.bin').read_bytes()
        anchor=(path/'trusted-key.bin').read_bytes()
        info=json.loads((path/'verification.json').read_bytes())
        length=v['bytes']
        require(private(BASE/IMAGES[label]).st_size==length and private(path/'hashes.bin').st_size==length//128
                and length%524288==0 and len(anchor)==395 and len(head)==544 and
                head[:56]==struct.pack('<8s4I2Q16s',b'VROOT01',1,160,4096,0,length,length//4096,UUID(v['uuid']).bytes)
                and head[56:88].hex()==v['sha256']==info['image_sha256'] and
                head[88:120].hex()==sha(path/'hashes.bin') and
                head[120:152].hex()==info['trusted_key_sha256']==digest(anchor) and
                info['real_c_signature_and_block_verification'] is True and
                not info['original_image_modified'] and info['volume_uuid']==v['uuid'].upper() and
                info['blocks_verified']==length//4096 and info['generation']==1 and
                int.from_bytes(head[152:160],'little')==1,'different policy '+label)
        headers[label]=head
        anchors.add(digest(anchor))
        reports[label]={'blocks':length//4096,'bytes':length,'image_sha256':v['sha256'],
                        'header_sha256':digest(head),'table_sha256':head[88:120].hex(),
                        'verified_blocks':info['blocks_verified'],'volume_uuid':v['uuid']}
    require(len(anchors)==1,'different owner anchors')
    windows,span=volumes.layout(headers)
    page=volumes.manifest(windows,span)
    policies=struct.pack('<8s9Q',b'VROOTB01',1,3,1712,80,544,624,544,1168,544)+b''.join(headers.values())
    return page,policies,{'version':'27.3.1','build':'26C91','source_evidence_sha256':PREV,
             'scope':'Unmodified 26C91 restore images. Local installation-owner signatures for VerifiedRoot.',
             'volumes':reports,'trusted_public_key_sha256':anchors.pop(),'vrootb01_sha256':digest(policies),
             'bytes_per_block':4096,'blocks_verified':sum(r['blocks'] for r in reports.values()),
             'manifest_tool_sha256':TOOL,'verification_tool_sha256':VERIFY,
             'layout':'SHNGROOT v2','logical_bytes':span,'layout_sha256':digest(page),'windows':windows,
             'apple_personalization':False,'surface_execution':False,'root_mounted':False,'boot_verified':False}


def create():
    items=inputs()
    require(not os.path.lexists(OUT) and not os.path.lexists(EVIDENCE) and
            shutil.disk_usage(BASE).free>2<<30,'new private output required')
    kit=check('VerifiedRoot')
    make=kit/'tools/manifest.py'
    verify=kit/'tools/verify_image.py'
    require(sha(make)==TOOL and sha(verify)==VERIFY,'tool changed')
    # Keep signing material only in a private, ignored build directory.
    # The Surface gets the signed policy and public anchor only.
    stage=Path(tempfile.mkdtemp(dir=BASE,prefix='windows-'))
    print('Preparing verified volume tables',stage.name,flush=True)
    with tempfile.TemporaryDirectory(dir=stage) as tmp:
        work=Path(tmp)
        ssl,version=runtime.openssl_env(work)
        library=work/'verify.dylib'
        subprocess.run(['xcrun','clang','-std=c11','-Wall','-Wextra','-Werror','-dynamiclib',
             '-I',kit/'include','-I',ssl/'include',kit/'src/verified_root.c',kit/'tests/openssl_provider.c',
             '-L',ssl/'lib','-lcrypto','-o',library],check=True,timeout=120)
        keys=stage/'keys'
        keys.mkdir(mode=0o700)
        key=keys/'owner.pem'
        pub=keys/'owner-public.pem'
        subprocess.run(['openssl','genpkey','-algorithm','RSA','-pkeyopt','rsa_keygen_bits:3072','-out',key],
                       check=True,capture_output=True,timeout=90)
        require(private(key).st_mode&0o077==0,'non-private key')
        subprocess.run(['openssl','pkey','-in',key,'-pubout','-out',pub],check=True,capture_output=True)
        for label in reversed(LABELS):
            v=items[label]
            image=BASE/IMAGES[label]
            before=private(image)
            require(before.st_size==v['bytes'],'length')
            path=stage/label
            print(label,before.st_size,'bytes',flush=True)
            subprocess.run([sys.executable,'-B',make,'--image',image,'--volume-uuid',v['uuid'],
                            '--private-key',key,'--public-key',pub,'--generation','1','--output',path],
                           check=True,timeout=1800,stdout=subprocess.DEVNULL)
            meta=json.loads((path/'manifest.json').read_bytes())
            require(meta['image_sha256']==v['sha256'] and meta['signature_verified_by_openssl'] is True and
                    meta['hash_table_sha256']==sha(path/'hashes.bin'),'image changed')
            with (path/'manifest.bin').open('rb') as f:
                (path/'manifest.header.bin').write_bytes(f.read(544))
            subprocess.run([sys.executable,'-B',verify,'--library',library,'--manifest',path/'manifest.bin',
                            '--trusted-key',path/'trusted-key.bin','--image',image,'--volume-uuid',v['uuid'],
                            '--minimum-generation','1','--output',path/'verification.json'],check=True,timeout=1800)
            after=private(image)
            require(os.path.samestat(before,after) and before.st_mtime_ns==after.st_mtime_ns,'different source')
    page,policies,info=describe(stage)
    for name,data in [('LAYOUT.BIN',page),('POLICIES.BIN',policies)]:
        with (stage/name).open('xb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
    require(not os.path.lexists(OUT),'destination appeared')
    stage.rename(OUT)
    record(EVIDENCE,info)
    print('Verified for the Surface storage provider',info['blocks_verified'],'blocks',flush=True)


if __name__=='__main__':
    os.umask(0o077)
    require(len(sys.argv)==1,'fixed images only')
    create()
