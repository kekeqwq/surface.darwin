"""Cross-compile the release launch-data interface. Keep the original policy hook and its return."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

import denali_26c91_profile as abi
import denali_26c91_images as images
import denali_ssd_xnu_bundle as prior
from denali_ssd_xnu import PROFILE, field, execute
from r0 import require,sha
from sources import ROOT,check

TREE=field.TREE
XNU=TREE/'.cache/xnu-work'
OLD=ROOT/'build/denali-entry-5ntyz9uo'/PROFILE
SRC={
    'bsd/kern/kern_cs.c':'0eb7940ba83a2d60682519f6924fa39e8630a7f8359b7d319dd4aa561fb9d186',
    'bsd/kern/kern_exec.c':'4fb6cab801bd0f98a542e561c31514ebc78a1f7347176865a97019f16f43ef65',
    'bsd/sys/imgact.h':'ba5ef541ed4851cf79397b99bf71d9604790dc1387ae125675b7af35b57090b1',
    'bsd/sys/codesign.h':'9fcf5493f3c1df43cc53796ff675004ced21849bb437b596c6a7d6c89a78bf4a',
    'osfmk/kern/cs_blobs.h':'71179676100bab2b321abd888237d4a6eda0088489f9930a77559c517d8c7c80',
    'security/mac_process.c':'54e23a8f2f6da455d71ac53481e4ce74f19e88be76cb7042de6cef4c2111e756',
    'config/Private.exports':'ba5947225e760249efcfcac760bb56842f89734753ba0ecc65be8701ee9585e6'}
PINS={
    OLD/'kern_exec.c':'1d9496b589ea30a2c04019d25c47cffed3f4f02dfc1350400f31d4f1f0c75947',
    OLD/'kern_exec.argv.json':'11e0e41c72b2432b228892309cc294e8811fa6e4d409e5366d9e5335f0c5a6ba',
    OLD/'kern_exec_internal.h':'0d19f6e5b927a6f365f454f2e6f6e63726875c43c8c62bc8c9bafe8f56d65b9c',
    prior.FOLDER/'link.filelist':'1ef46f5b8e37ef614396bc34abba06594ec20b9c7dc48474a4218e2dca2535cb',
    prior.FOLDER/'link.argv.json':'0f7a5b3bfb9b53b3bb86efbe09fc1dc7ce00e218406930fa00708af63d175f6e',
    field.OBJ/'bsd/DEVELOPMENT/kern_cs.o.json':'009c156c23917b1c8c7ffa22f5df2829b628ef465a50916456262b0e55a7b118',
    field.OBJ/'security/DEVELOPMENT/mac_process.o.json':'025464c86b89a60ea97140bad193e9034e6ab88265033200a45992cd4b5fac76'}
SYMS=['_launch_constraint_data_get_'+s for s in ('is_exec','caller_is_platform_binary','caller_is_xpc_launcher')]


def prepare(work):
    require(all(sha(p)==v for p,v in PINS.items()) and all(sha(XNU/k)==v for k,v in SRC.items()),
            'different native input')
    patch=abi.load(images.BASE,'launch-kpi.patch')
    d=work/'interface'
    for k in SRC:
        p=d/k
        p.parent.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(OLD/'kern_exec.c' if p.name=='kern_exec.c' else XNU/k,p)
    shutil.copyfile(OLD/'kern_exec_internal.h',d/'bsd/kern/kern_exec_internal.h')
    subprocess.run(['/usr/bin/patch','-p1','-F','0','-f','-i',patch],cwd=d,check=True,timeout=15)
    hook=d/'security/mac_process.c'
    require('hook(curp, original_parent_id, responsible_pid,' in hook.read_text() and
            'lcd.is_exec = (imgp->ip_flags & IMGPF_EXEC) != 0;' in hook.read_text() and
            all(k in (d/'config/Private.exports').read_text().splitlines() for k in SYMS),
            'incomplete launch data')
    # The original structure ended in a 32-bit word after a 64-bit member.
    # The two new fields must use existing padding so other objects agree.
    with (d/'bsd/sys/imgact.h').open('a') as out:
        out.write('''
#ifndef DENALI_26C91_LAYOUT
#define DENALI_26C91_LAYOUT 1
_Static_assert(sizeof(struct image_params)==__builtin_offsetof(struct image_params,ip_flags2)+8,
               "unexpected image_params size");
_Static_assert(__builtin_offsetof(struct image_params,ip_caller_is_xpc_launcher)==
               __builtin_offsetof(struct image_params,ip_flags2)+5, "unexpected image_params offset");
#endif
''')
    return d


def objects(work,dest,env):
    d=prepare(work)
    replacements={}
    for unit,rel,sub in [('kern_cs','bsd/kern','bsd'),('kern_exec','bsd/kern','bsd'),
                         ('mac_process','security','security')]:
        cwd=field.OBJ/sub/'DEVELOPMENT'
        obj=cwd/(unit+'.o')
        src=d/rel/(unit+'.c')
        if unit=='kern_exec':
            obj=OLD/obj.name
            args=json.loads((OLD/'kern_exec.argv.json').read_bytes())
        else:
            record=json.loads(Path(str(obj)+'.json').read_text().strip().removesuffix(','))
            args=[s.replace('/private/tmp/denali-xsn4s0os/out/tree/',str(TREE)+'/') for s in record['arguments']]
        require(args[1]=='-xc' and Path(args[2]).name==src.name and args[3]=='-o' and
                Path(args[4]).name==obj.name and Path(args[0]).name=='clang','other build recipe')
        out=dest/obj.name
        dep=dest/(unit+'.d')
        args[2:5]=[str(src),'-o',str(out)]
        args[6:6]=['-I',str(d/'bsd'),'-I',str(d/'osfmk'),'-iquote',str((XNU/rel).resolve()),
                   '-MD','-MF',str(dep),'-fdebug-prefix-map='+str(work)+'=/denali/26C91']
        execute(dest,unit,args,cwd,env)
        headers=dep.read_text()
        required=['osfmk/kern/cs_blobs.h']+(['bsd/sys/imgact.h'] if unit!='kern_cs' else ['bsd/sys/codesign.h'])
        require(all(str(d/h) in headers for h in required),'private headers missing from '+unit)
        os.utime(out,(1577836800,)*2)
        replacements[str(obj)]=str(out)
    return replacements


def link(work,replacements,env,archive=None,storage=None):
    dest=work/PROFILE
    old=prior.FOLDER
    rows=(old/'link.filelist').read_text().splitlines()
    require(all(rows.count(k)==1 and Path(v).is_file() for k,v in replacements.items()),'wrong native objects')
    rows=[replacements.get(v,v) for v in rows]
    require(all(Path(v).is_file() for v in rows),'missing link input')
    (dest/'link.filelist').write_text('\n'.join(rows)+'\n')
    args=json.loads((old/'link.argv.json').read_text())
    library=old/'armcpu/libArmCpu.a'
    require(sha(library)==prior.LIB and args.count('-Wl,-force_load,'+str(library))==1,'other CPU archive')
    argv=[]
    for s in args:
        if s=='-Wl,-force_load,'+str(library):
            argv.append('-Wl,-force_load,'+str(archive or library))
            if storage is not None:
                require(storage==dest/'libDenaliRoot.a' and storage.is_file(),'storage archive path')
                argv.append('-Wl,-force_load,'+str(storage))
        else:
            argv.append(s.replace(str(old)+'/',str(dest)+'/'))
    native=dest/'mach.development.bcm2837'
    require(argv[argv.index('-o')+1]==str(native) and str(dest/'link.filelist') in argv and
            '-Wl,-map,'+str(dest/'mach.development.map') in argv,'wrong link paths')
    argv.extend('-Wl,-u,'+s for s in SYMS)
    execute(dest,'link',argv,TREE,env)
    seal=TREE/'scripts/seal-source-crypto-kernel.py'
    require(sha(seal)==sha(check('core')/'scripts/seal-source-crypto-kernel.py'),'different sealer')
    subprocess.run([os.sys.executable,'-B',seal,native],check=True,cwd=TREE,env=env,timeout=120)
    exported=set(subprocess.check_output(['xcrun','nm','-gUj',native],text=True).splitlines())
    require(set(SYMS)<=exported and '_launch_constraint_data_get_launch_type' in exported,'missing launch getters')
    print('26C91 native',sha(native),flush=True)


def native_build():
    require(os.geteuid() and shutil.disk_usage(ROOT).free>2<<30,'private build space')
    work=Path(tempfile.mkdtemp(prefix='release-kpi-',dir=ROOT/'build'))
    print(work.name,flush=True)
    dest=work/PROFILE
    dest.mkdir()
    (work/'tree').symlink_to(TREE,target_is_directory=True)
    env=dict(field.runtime.environment(),ZERO_AR_DATE='1')
    link(work,objects(work,dest,env),env)
    return work
