"""SSD08: compile the field's XNU guards from the same image bounds as its EFI loader."""
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile

import denali_26c91 as release
import denali_26c91_driver as efi
import denali_26c91_kpi as kpi
import denali_ssd_xnu as old
from denali_26c91_kpi import PROFILE, execute, field
from denali_ssd_xnu import one
from r0 import require,sha
from sources import ROOT

PRIOR=efi.prior.FOLDER
SOURCE='d38d0e7091febb06156940375b9fa40f6556d1eb93166acd9245c5d54b16b354'
RECIPE='ff47fd27638c52105d886e0786cf3a9b3956559dd892be8f9bd389a09ac6ec88'


def corrected():
    require(sha(PRIOR/'arm_init.c')==SOURCE and sha(PRIOR/'arm_init.argv.json')==RECIPE and
            sha(PRIOR/'denali_ec0_packet.h')=='d5b0f60dadba9a99192bd070af4bf3d91c6043d9fce771307c011636d34d5379',
            'other XNU entry source')
    require(efi.END==0x8814000 and efi.HEAD-efi.USED==96<<20 and
            efi.USED==0x8888000 and efi.HEAD==0xe888000,'layout drift')
    result={k.name:k.read_text() for k in PRIOR.iterdir() if k.suffix in ('.inc','.h') or k.name=='arm_init.c'}
    src=result['arm_init.c']
    for before,after in ((0x8804000,efi.END),(0x8878000,efi.USED),(0xe878000,efi.HEAD),(0xa878000,efi.USED+(32<<20))):
        src=one(src,hex(before),hex(after))
    # Step 0 precedes the guard. An extra white tile is a failed boundary check.
    anchor='args->topOfKernelData != args->physBase + '+hex(efi.USED)+' || xmaxmem != 0) {'
    src=one(src,anchor,anchor+'\n\t\t(void)denali_vm_mark(args, 1);')
    result['arm_init.c']=src
    result['denali_ec0_packet.h']=one(result['denali_ec0_packet.h'],'0x8804000U',hex(efi.END)+'U')
    require(all(k not in s for s in result.values() for k in ('0x8878000','0xe878000','0x8804000')),
            'stale image guard')
    return result


def compile_init(dest,env):
    for name,src in corrected().items():
        (dest/name).write_text(src)
    args=[s.replace(str(PRIOR)+'/',str(dest)+'/').replace(str(PRIOR)+'=',str(dest)+'=')
          for s in json.loads((PRIOR/'arm_init.argv.json').read_bytes())]
    require(args[1:5]==['-xc',str(dest/'arm_init.c'),'-o',str(dest/'arm_init.o')] and
            all(str(PRIOR) not in s for s in args),'unisolated ARM init')
    execute(dest,'arm_init',args,field.OBJ/'osfmk/DEVELOPMENT',env)
    os.utime(args[4],(1577836800,1577836800))
    return {str(PRIOR/'arm_init.o'):args[4]}


def assembler():
    path=kpi.OLD/'start.s'
    require(sha(path)=='427c3dda1bbffe314cf1a84b2744e7592d7a3d0c338d51f841961882a722737b' and
            sha(kpi.OLD/'start.argv.json')=='3dcecc9a07f17a37873f48a9d0dc5d0ce58ce168d787667bc27383cc65eddd98'
            and sha(kpi.OLD/'start.o')=='52f4f83e712859c75b1fe9c9053f6eeb3c0acb620bbd7bb5d645246587c16f0e','first CPU inputs')
    small=efi.USED+(32<<20)
    pages=(efi.HEAD+16384)%(2<<20)//4096
    require(pages==140 and (efi.HEAD+16384)//(2<<20)==116 and (small+16384)//(2<<20)==84 and
            efi.HEAD&65535==efi.USED&65535==small&65535==0x8000 and
            efi.END==0x8800000+20*4096,'head decomposition')
    # The first L3 begins at page 4. After 115 full 2 MiB blocks, the last L3
    # covers exactly 140 pages. The page after the allocation must still fault.
    src=one(path.read_text(),'mov x9, #0x8800000\n    add x9, x9, #4, lsl #12',
            'mov x9, #0x8800000\n    add x9, x9, #20, lsl #12')
    for before,after in (('movk x11, #0x887,',f'movk x11, #{efi.USED>>16:#x},'),
                         ('cmp x5, #124',f'cmp x5, #{pages}'),
                         ('movk x9, #0xa87,',f'movk x9, #{small>>16:#x},'),
                         ('movk x9, #0xe87,',f'movk x9, #{efi.HEAD>>16:#x},')):
        src=one(src,before,after)
    return src


def entry_objects(dest,env):
    args=json.loads((kpi.OLD/'start.argv.json').read_bytes())
    require(args[1:5]==['-xassembler-with-cpp',str(kpi.OLD/'start.s'),'-o',str(kpi.OLD/'start.o')],
            'assembler recipe')
    args[2:5]=[str(dest/'start.s'),'-o',str(dest/'start.o')]
    (dest/'start.s').write_text(assembler())
    execute(dest,'start',args,field.OBJ/'osfmk/DEVELOPMENT',env)
    os.utime(args[4],(1577836800,1577836800))
    return {str(kpi.OLD/'start.o'):args[4]}|compile_init(dest,env)


def launch_objects():
    path=efi.release.FOLDER/'link.filelist'
    require(sha(path)=='5b96ee9b4d13e86a449b6d9d01a5cf5d2feb606af32db41f11b65d13e9547854','previous inputs')
    expected={'kern_cs.o':'b6b6dda1709aafe260a0d6b6c4895bff1471c813584d171a28af7d7861bd3842',
              'kern_exec.o':'02790b6467482ba6dcb68310d6baa7eb741390b4d0f7ab86bda16e95804e0085',
              'mac_process.o':'2db7b9f115125ef442839bc4c155f18eb22f1c0c945f8db354713edebe338f9f'}
    base=(PRIOR/'link.filelist').read_text().splitlines()
    diff={a:b for a,b in zip(base,path.read_text().splitlines(),strict=True) if a!=b}
    require(len(diff)==3 and {Path(p).name:sha(Path(p)) for p in diff.values()}==expected,'other interface')
    return diff


def build():
    require(os.geteuid() and shutil.disk_usage(ROOT).free>2<<30,'user and space')
    work=Path(tempfile.mkdtemp(prefix='c91-bounds-',dir=ROOT/'build'))
    print(work.name,flush=True)
    (work/'tree').symlink_to(field.TREE,target_is_directory=True)
    dest=work/PROFILE
    dest.mkdir()
    env=dict(field.runtime.environment(),ZERO_AR_DATE='1')
    replacements=entry_objects(dest,env)|launch_objects()
    kpi.link(work,replacements,env)
    report=release.prelink(work)
    require(report['bytes']==efi.END and report['text_delta']==efi.DELTA and
            int(report['entry'],16)-efi.layout.VA==efi.ENTRY and report['trust_sha256']==efi.release.TRUST,
            'recompute actual firmware layout')
    for p in (work/'release.json',dest/'mach.development.map',efi.layout.fileset(work).with_name('verified.json')):
        print(p.name,sha(p),flush=True)


if __name__=='__main__':
    os.umask(0o077)
    require(len(sys.argv)==1,'fixed build')
    build()
