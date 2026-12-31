"""Make the initial APFS Data disk, using the pinned UniXNU template copier.
Only the ownership-preserving copy runs with macOS administrator authorization.
No account, setup marker or automatic login is provisioned.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import uuid

from denali_26c91_target import WORK,pack
from r0 import require,sha
from sources import check

GIB=64
BASE=WORK/'DataBase.dbr'
DATA=WORK/'Data91.dbr'
REPORT=WORK/'data.json'
HASHES={'make-macos-data-seed.py':'ab740ecd05b85eaf891113721cc925c2ea250e588dd9a5b5bff10f09c74cd66a',
        'macos_account.py':'e3fab64dfeb146f8dbd732d835eb124d3d04e36a48d0924946992e87c7f47e73',
        'seed-data-grow.py':'f9caab5325a6146a18e1d2913e1f16c248ec601a07a2621ac2d51e1473526916',
        'packed_ramdisk.py':'efb5fac21ae94dcb1aecd47da2b73a7112b487e43692ac6396858552d27a0e48'}
OS_HASH='efda5932e82e16be774cc93f6fb75072dfc8033f44f2c4a7bcfd0ebc90679f02'

COPY=r'''
import hashlib,os,pathlib,stat,sys,tempfile
P=pathlib.Path
uid,gid=int(sys.argv[1]),int(sys.argv[2])
image=P(sys.argv[3])
os.umask(0o077)
if os.geteuid()!=0 or uid<=0 or gid<=0: sys.exit('wrong user')
def read_checked(p,pin):
    buf=p.read_bytes()
    if hashlib.sha256(buf).hexdigest()!=pin: sys.exit('copier input changed')
    return buf
info=image.lstat()
if not stat.S_ISREG(info.st_mode) or info.st_size!=14392754176 or info.st_mode&0o222:
    sys.exit('expected immutable local OS input')
with image.open('rb') as stream:
    digest=hashlib.sha256()
    for block in iter(lambda:stream.read(8<<20),b''): digest.update(block)
if digest.hexdigest()!=system_hash: sys.exit('system input differs')
with tempfile.TemporaryDirectory(dir='/private/var/tmp',prefix='denali-owner-') as scratch:
    root=P(scratch)
    for name,source in files.items():
        where=root/('drivers/DarwinBoot/Test' if name=='packed_ramdisk.py' else 'scripts')/name
        where.parent.mkdir(parents=True,exist_ok=True)
        where.write_bytes(read_checked(P(source),pins[name]))
    script=root/'scripts/make-macos-data-seed.py'
    # Grow the container later, unprivileged. Keep the new APFS-generated UUID.
    source=script.read_text()
    source=source[:source.index("        candidate = work / 'data.dbr'")]+"""
        base.replace(args.output)

main()
"""
    source=source.replace("'attach', '-readonly', '-nobrowse', '-noverify',",
        "'attach', '-readonly', '-nobrowse', '-owners', 'on', '-imagekey', 'diskimage-class=CRawDiskImage',")
    # Only use a fresh read-only view with ownership enabled. Reject a
    # writable attachment of the same input, even for a future rebuild.
    first=source.index("        mounts = [Path(item['mount-point'])")
    stop=source.index("    with tempfile.TemporaryDirectory(prefix='macos-os-')",first)
    source=source[:first]+source[stop:]
    now=image.lstat()
    if not os.path.samestat(info,now) or info.st_mtime_ns!=now.st_mtime_ns: sys.exit('OS input changed')
    dest=root/'new.dbr'
    sys.path.insert(0,str(script.parent))
    sys.argv=[str(script),str(image),str(dest),'--gib','64']
    exec(compile(source,str(script),'exec'),{'__name__':'__main__','__file__':str(script)})
    dest.chmod(0o600)
    os.chown(dest,uid,gid)
    fd,name=tempfile.mkstemp(dir='/private/var/tmp',prefix='denali-initial-',suffix='.dbr')
    os.close(fd)
    os.replace(dest,name)
    print('DENALI-OUTPUT='+name)
'''


def paths():
    files={k:(check('DarwinBoot')/'Test' if k=='packed_ramdisk.py' else check('core')/'scripts')/k for k in HASHES}
    require(all(sha(p)==HASHES[k] for k,p in files.items()),'copier input drift')
    return files


def copy(files):
    image=pack.vroot.BASE/pack.vroot.IMAGES['OS']
    require(os.geteuid()>0 and not BASE.exists() and shutil.disk_usage(WORK).free>4<<30,'copy conditions')
    scripts={k:str(v) for k,v in files.items() if k!='seed-data-grow.py'}
    code=f'files={scripts!r}\npins={HASHES!r}\nsystem_hash={OS_HASH!r}\n'+COPY
    cmd=shlex.join(['/usr/bin/env','-i','PATH=/usr/bin:/bin:/usr/sbin:/sbin','HOME=/var/root','LC_ALL=C',
                    '/usr/bin/python3','-IBS','-c',code,str(os.getuid()),str(os.getgid()),str(image)])
    dialog='''on run argv
    with timeout of 1200 seconds
        return do shell script (item 1 of argv) with administrator privileges with prompt "为 Surface 制作 macOS 27.3.1 Data 初始卷，保留用户和服务文件的所有者。仅读取系统镜像并写入临时镜像。"
    end timeout
end run'''
    proc=subprocess.run(['/usr/bin/osascript','-e',dialog,cmd],stdout=subprocess.PIPE,text=True)
    if proc.returncode: sys.exit('Data template copy did not complete')
    matches=re.findall(r'^DENALI-OUTPUT=(/private/var/tmp/denali-initial-[a-z0-9_]+\.dbr)$',proc.stdout,re.M)
    require(len(matches)==1,'missing Data copy output')
    path=Path(matches[0])
    require(path.is_file() and not path.is_symlink() and path.stat().st_uid==os.getuid() and
            32<path.stat().st_size<=256<<20,'invalid Data copy')
    with BASE.open('xb') as out, path.open('rb') as src:
        shutil.copyfileobj(src,out)
    require(sha(path)==sha(BASE),'copy incomplete')
    path.unlink()
    print('Data template packed',BASE.stat().st_size,flush=True)


def inspect(path):
    files=paths()
    sys.path.insert(0,str(files['packed_ramdisk.py'].parent))
    import packed_ramdisk as p
    require(sha(Path(p.__file__))==HASHES['packed_ramdisk.py'],'different inspector')
    blob=path.read_bytes()
    size,regions=p.regions(blob)
    require(regions and not regions[0][0] and regions[0][1][32:36]==b'NXSB','APFS Data header')
    ids=set()
    for off,buf in regions:
        for j in range(0,len(buf),4096):
            if buf[j+32:j+36]==b'APSB':
                ids.add(str(uuid.UUID(bytes=bytes(buf[j+240:j+256]))))
    require(len(ids)==1 and size in (512<<20,GIB<<30),'expected one APFS Data volume')
    return {'volume_uuid':ids.pop(),'logical':size,'bytes':len(blob),'sha256':hashlib.sha256(blob).hexdigest(),
            'seed_identity':p.logical_hash(size,regions),'extents':len(regions)}


def prepare():
    files=paths()
    if REPORT.exists():
        result=inspect(DATA)
        require(json.loads(REPORT.read_text())==result and result['logical']==GIB<<30,'existing seed changed')
        print('Existing Data disk',result['bytes'],result['logical'],flush=True)
        return
    if not BASE.exists(): copy(files)
    template=inspect(BASE)
    if not DATA.exists():
        with tempfile.TemporaryDirectory(dir=WORK) as td:
            script=Path(td)/'scripts/seed-data-grow.py'
            module=Path(td)/'drivers/DarwinBoot/Test/packed_ramdisk.py'
            for path in (script,module):
                path.parent.mkdir(parents=True)
                shutil.copyfile(files[path.name],path)
            tmp=Path(td)/'data.dbr'
            subprocess.run([sys.executable,'-IBS',script,'--gib',str(GIB),BASE,tmp],check=True)
            candidate=inspect(tmp)
            require(candidate['volume_uuid']==template['volume_uuid'] and candidate['logical']==GIB<<30,'grown Data identity')
            tmp.rename(DATA)
    result=inspect(DATA)
    require(result['volume_uuid']==template['volume_uuid'] and result['logical']==GIB<<30,'wrong Data identity')
    with REPORT.open('x') as f:
        json.dump(result,f,indent=2)
    print('Data disk packed',result['bytes'],result['logical'],flush=True)


if __name__=='__main__':
    os.umask(0o077)
    require(len(sys.argv)==2 and sys.argv[1]=='--prepare' and os.geteuid(),'use --prepare as the owner')
    prepare()
