"""Data-only upstream 26C91 profile and two reviewed site manifests.
Use a private copy of the existing pinned prelinker. Never modify a source checkout.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import urllib.request

from r0 import require, sha, toml
from sources import check

PROFILE='3714d05b04a8b961f0267eda58ed5b1c8c44809d'
SITES16='add02ea18aa3f781258807a2a81a258103897d6e'
SITES17='813d1f53d7f0a9b99b6050156412156a3a025995'
FIXTURE='fileset-26C91-symbols.json'
FILES={
    'launch-kpi.patch':(f'wf1nder/UniXNU/{PROFILE}/patches/xnu-12377/darwin26-launch-constraint-kpi.patch',
                        'b83a0d1657e5f72eb33778daf7199fe6ace5ae2efacc8720a263154619ea2749'),
    'profile.toml':(f'wf1nder/UniXNU/{PROFILE}/profiles/os/macos-27.3.1-26C91/profile.toml',
                    '723fca398f9598c7fcad77723ef94f87f88752adfc332bb1c7a969b1b1d576c4'),
    'pr16.json':(f'beautyliuliuligithub/XnuPrelink/{SITES16}/fixtures/{FIXTURE}',
                 'd4b8579f43bbb847848f93548c17e85c1ec2d8332b1ddcf1d2db8f232930aad2'),
    'pr17.json':(f'wf1nder/XnuPrelink/{SITES17}/fixtures/{FIXTURE}',
                 '2349aae6ea8f690d3197c175ae51212bd7b446cd63c2d6b667a6da866cb26126')}
ADDITIONAL={'com.apple.driver.AppleTopCaseDriverV2','com.apple.filesystems.smbfs',
            'com.apple.kec.Compression','com.apple.kext.triggers'}


def load(base, name):
    folder=base/'upstream-abi'
    if not folder.is_dir():
        folder.mkdir(mode=0o700,exist_ok=True)
    rel,pin=FILES[name]
    path=folder/name
    require(folder.resolve()==folder and folder.stat().st_uid==os.getuid(),'different directory')
    if not os.path.lexists(path):
        url='https://raw.githubusercontent.com/'+rel
        with urllib.request.urlopen(url,timeout=40) as r:
            data=r.read(65536)
            require(r.geturl()==url and r.status==200 and hashlib.sha256(data).hexdigest()==pin,
                    'unverified upstream data')
        with path.open('xb') as f:
            f.write(data)
    require(path.resolve()==path and path.is_file() and path.stat().st_nlink==1 and sha(path)==pin,
            'upstream data changed')
    return path


def bindings(path,kc):
    doc=json.loads(path.read_bytes())
    require(doc['inputs']=={'entry':'com.apple.kernel','kernelcache_sha256':kc} and
            len(doc['sites'])==3 and all(i['evidence'] for i in doc['sites']), 'unrelated or incomplete data')
    return sorted((v['site'],v['native_symbol'],v.get('addend',0)) for v in doc['sites'])


def release(base,identity,subset):
    doc=toml(load(base,'profile.toml'))
    spec=doc['kernel']['prelink']
    kc=spec['kernelcache_sha256']
    require(doc['ipsw']==identity and kc==subset['kernelcache_sha256'] and
            spec['tool']==subset['tool'] and spec['kernel']==subset['kernel'] and
            len(spec['roots'])==len(set(spec['roots']))==77 and len(set(subset['roots']))==73 and
            set(spec['roots'])==set(subset['roots'])|ADDITIONAL and
            spec['early_security_init'].startswith('com.apple.driver.AppleMobileFileIntegrity=0x'),
            'other release, selection or registration')
    require(bindings(load(base,'pr16.json'),kc)==bindings(load(base,'pr17.json'),kc),
            'upstream binding records disagree')
    return doc


def kit(base,folder):
    src=check('XnuPrelink')
    dst=folder/'prelink-26C91'
    (dst/'fixtures').mkdir(parents=True,mode=0o700)
    for path in sorted(src.glob('*.py')):
        if path.name.startswith('test_'):
            continue
        require(not path.is_symlink() and path.is_file(),'different prelinker layout')
        shutil.copyfile(path,dst/path.name)
        require(sha(dst/path.name)==sha(path),'source copy changed')
    # Keep a single matching data file. Both records describe the same sites.
    shutil.copyfile(load(base,'pr17.json'),dst/'fixtures'/FIXTURE)
    require(sha(dst/'fixtures'/FIXTURE)==FILES['pr17.json'][1],'fixture copy')
    check('XnuPrelink')
    return dst/'emit_prelink.py'
