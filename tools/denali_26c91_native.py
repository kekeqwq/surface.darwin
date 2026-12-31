"""Build the 26C91 single-CPU native queue and bounded ESP file exercise for Denali."""
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

import denali_26c91_bounds as bounds
import denali_26c91_entry as initial
import denali_26c91_entry_receipt as media
from denali_26c91_bounds import PRIOR, PROFILE, efi, execute, field, kpi, old, one, release
from r0 import require, sha
from sources import ROOT

BODY = ROOT/'probe/denali_ssd_native.inc'
PREV = '48e04e868f68f89d3aa446203762be0a330a1109ef7add090e9824df7f73dd75'
RAW = 'd67be73426f127b60fd56e4a15ae21ff1b8f4c18857f44c505601dbd9f871d4c'
SOURCE = '6922fc3f328b9e4fc87b30ebfc0b1d11a10cf6b7e2f31c94de4fe94460e36bf1'
RETURN = '2749c839dccc40d44d5fb58c1ca54e7e664026e0feaae4401ef030160dffc2e3'


def initial_state():
    require(sha(media.OUTPUT)==PREV and sha(media.WORK/'usb-readback.json')==RAW and
            sha(initial.live.OUTPUT)==initial.HARDWARE and sha(PRIOR/'ArmCpu.cpp')==SOURCE and
            sha(PRIOR/'return.argv.json')==RETURN and sha(old.BODY)==old.PINS[old.BODY], 'SSD08 input drift')
    hw=json.loads(initial.live.OUTPUT.read_bytes())['uefi']
    require(hw['ticket']=='SSD07a PASS UEFI NVMe NO WRITES' and hw['gpt_crc32']=='af746724' and
            hw['file']=='DNA4C75E.BIN' and hw['first_lba']=='0x80080' and hw['bytes_verified']==65536 and
            hw['nsid']==1 and hw['sectors']==2000409264 and hw['coherent'] and hw['address_bits']==40 and
            hw['sid']=='00060100' and hw['identify']['flbas']=='10', 'unsupported device')
    return hw


def cpu():
    initial_state()
    old_probe=old.BODY.read_text()
    src=one(old_probe,old_probe[:old_probe.index('extern "C"')],'/* SSD09 reproduces SSD04 observations before native ownership. */\n')
    src=one(src,'pa != 0x70300000ULL)','pa != 0x70300000ULL && pa != 0x70301000ULL)')
    src=one(src,'pa,4096,kIODirectionOut','pa,4096,pa==0x70100000 ? kIODirectionOut : kIODirectionInOut')
    src=one(src,'kIOMapAnywhere | kIOMapReadOnly | kIOMapInhibitCache',
            'kIOMapAnywhere | (pa==0x70100000 ? kIOMapReadOnly : 0) | kIOMapInhibitCache')
    anchor='extern "C" __attribute__((noreturn,noinline)) void denali_ssd_observe(void);'
    src=one(src,anchor,BODY.read_text()+'\n'+anchor)
    src=one(src,'    ssd_finish(159,bits,cc);','''    ssd_mark(159,bits,cc);
    DenaliPage doorbell={};
    uintptr_t db=ssd_page(doorbell,0x70301000);
    denali_ssd_native(root,ep,bar,db);''')
    return one((PRIOR/'ArmCpu.cpp').read_text(),old_probe,src)


def sources(end):
    used=end+efi.USED-efi.END
    head=used+(96<<20)
    small=used+(32<<20)
    pages=(head+16384)%(2<<20)//4096
    require(efi.END<=end<efi.END+0x80000 and end%16384==0 and (head+16384)//(2<<20)==116 and
            (small+16384)//(2<<20)==84 and 140<=pages<512,'outside approved initial window')
    src=bounds.assembler()
    for before,after in (('add x9, x9, #20, lsl #12',f'add x9, x9, #{(end-0x8800000)//4096}, lsl #12'),
                         ('mov x11, #0x8000',f'mov x11, #{used&65535:#x}'),
                         ('movk x11, #0x888,',f'movk x11, #{used>>16:#x},'),
                         ('cmp x5, #140',f'cmp x5, #{pages}'),
                         ('mov x9, #0x8000',f'mov x9, #{small&65535:#x}'),
                         ('movk x9, #0xa88,',f'movk x9, #{small>>16:#x},'),
                         ('movk x9, #0xe88,',f'movk x9, #{head>>16:#x},')):
        require(src.count(before)==1,'expected unique early instruction')
        if before!=after:
            src=one(src,before,after)
    data=bounds.corrected()
    data['start.s']=src
    init=data['arm_init.c']
    for before,after in ((efi.END,end),(efi.USED,used),(efi.HEAD,head),(efi.USED+(32<<20),small)):
        init=one(init,hex(before),hex(after))
    data['arm_init.c']=one(init,'!sample && step > 175','!sample && step > 199')
    data['denali_ec0_packet.h']=one(data['denali_ec0_packet.h'],hex(efi.END)+'U',hex(end)+'U')
    panel=one(data['denali_interval.h'],'step <= 175','step <= 199')
    data['denali_interval.h']=one(panel,'color = step >= 160 ?', 'color = step == 198 ? 0xff20e040U : step >= 160 ?')
    data['denali_return.inc']=one(data['denali_return.inc'],'step <= 175','step <= 199')
    data['ArmCpu.cpp']=cpu()
    return data


def compile_native(work,end):
    (work/'tree').symlink_to(field.TREE,target_is_directory=True)
    dest=work/PROFILE
    dest.mkdir()
    env=dict(field.runtime.environment(),ZERO_AR_DATE='1')
    for name,source in sources(end).items():
        (dest/name).write_text(source)
    library=old.archive(dest,env)
    replacements=bounds.launch_objects()
    for unit,name,base in [('start','start.s',kpi.OLD),('arm_init','arm_init.c',PRIOR),
                           ('return','denali_return.inc',PRIOR)]:
        args=json.loads((base/(unit+'.argv.json')).read_bytes())
        obj=unit+'.o'
        require(args[2:5]==[str(base/name),'-o',str(base/obj)], 'unexpected object input')
        if unit=='start':
            args[2:5]=[str(dest/name),'-o',str(dest/obj)]
        else:
            args=[v.replace(str(base)+'/',str(dest)+'/').replace(str(base)+'=',str(dest)+'=') for v in args]
        require(args[2:5]==[str(dest/name),'-o',str(dest/obj)], 'bad destination')
        execute(dest,unit,args,field.OBJ/'osfmk/DEVELOPMENT',env)
        os.utime(args[4],(1577836800,1577836800))
        replacements[str(base/obj)]=args[4]
    kpi.link(work,replacements,env,archive=library)
    baseline,now=(efi.layout.segments((d/'mach.development.bcm2837').read_bytes(),0,2)
                  for d in (initial.FOLDER,dest))
    change={k:span-baseline[k][1] for k,(off,span) in now.items() if span!=baseline[k][1]}
    print('Native segment growth',change,flush=True)
    return efi.END+sum(x for k,x in change.items() if k not in ('__LINKEDIT','__DWARF'))


def build(end=0x8824000):
    require(os.geteuid() and shutil.disk_usage(ROOT).free>2<<30,'private build space')
    for attempt in range(3):
        work=Path(tempfile.mkdtemp(prefix='c91-nvme-',dir=ROOT/'build'))
        print(work.name,hex(end),flush=True)
        estimate=compile_native(work,end)
        if not attempt and estimate!=end:
            end=estimate
            continue
        report=release.prelink(work)
        if report['bytes']!=end:
            end=report['bytes']
            continue
        require(report['trust_sha256']==efi.release.TRUST,'other release trust cache')
        for p in (work/'release.json',work/PROFILE/'mach.development.map',efi.layout.fileset(work).with_name('verified.json')):
            print(p.name,sha(p),flush=True)
        return
    raise RuntimeError('geometry did not converge')


if __name__=='__main__':
    require(len(sys.argv)==1,'fixed field build')
    os.umask(0o077)
    build()
