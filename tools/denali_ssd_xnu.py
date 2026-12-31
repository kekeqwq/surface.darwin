"""SSD04. Cross-build a one-CPU Surface register observer from the S146 diagnostic. No system media."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import denali_match_map as prev
import denali_match_map_bundle as old
import denali_ssd_file_live as live
from denali_match_map import IO, PROFILE, RECIPE, UNITS, archive, execute, field, layout, members, one, parent, root
from r0 import require, sha
from sources import ROOT, check

BODY=ROOT/'probe/denali_ssd_xnu.inc'
PINS={BODY:'e949d15453a415cf9f5a1abc9d5cae56790e3ea43f013025b38813dec8704f20',
      live.OUTPUT:'a2cb4ec0ee618ea6914b6e5341108b3fe459d0eb83f1ac07c0e8b243731f8da0',
      live.CPU:'803d57d514c3680caa34da2dc7efe8c483ebc9adf9183a61aab499eedea5149c',
      Path(prev.__file__):old.BUILDER}

STEPS={151:'root map',152:'root identity',153:'root link',154:'endpoint identity',
       155:'commands and power',156:'BAR map',157:'first register load',158:'stable CC and CSTS',
       159:'NVMe registers read twice',160:'root map failed',161:'other root ID',162:'root routing',
       163:'no stable link',164:'endpoint map failed',165:'other endpoint ID',166:'class or header',
       167:'no power status',168:'not D0 or Memory Space disabled',169:'BAR moved',170:'bridge window',
       171:'BAR mapping failed',172:'configuration changed',173:'version unavailable',174:'invalid CAP',
       175:'unstable CC or CSTS'}

TILES='''    if (step >= 151) {
        if (step == 151) {
            for (unsigned y = 0; y < 32; ++y)
                for (unsigned x = 2560; x < 2880; ++x) bank[y*pitch+x] = 0xff000000U;
        }
        const unsigned pos = step <= 159 ? step - 151 : 9;
        start = 2560 + 32*pos;
        active = 24;
        width = 32;
        color = step >= 160 ? 0xffffa000U : step == 159 ? 0xff20e040U : 0xff00ffffU;
    } else if (step >= 138) {'''

PACK='''    if (step >= 151 && step <= 175) {
        extern unsigned denali_ssd_bits, denali_ssd_detail;
        if (!out || phase != 15 || (denali_ssd_bits >> 24) != 0xd3U) return 0;
        const unsigned h = 0xff00U | step;
        out->offset = denali_ssd_bits;
        out->instruction = denali_ssd_detail;
        out->context = (h<<16) | denali_ec0_crc(out->offset,out->instruction,h);
        return 1;
    }
'''


def sources():
    require(all(sha(p)==pin for p,pin in PINS.items()), 'different observer or hardware evidence')
    field_result=json.loads(live.OUTPUT.read_bytes())['read']
    require(field_result['bar0_host']==field_result['bar0_bus']=='0x70300000' and
            field_result['bar0_size']=='0x4000' and field_result['base']=='0x70000000' and
            field_result['buses']==[0,1] and field_result['mcfg_segment']==6 and
            json.loads(live.CPU.read_bytes())['armcpu_mapgic_returned_true'], 'other field values')
    data=prev.sources()
    require(all((old.FOLDER/k).read_text()==v for k,v in data.items()), 'CPU baseline mismatch')
    src=data['ArmCpu.cpp']
    anchor='bool ArmCpu::start (IOService *provider)'
    src=one(src,anchor,BODY.read_text()+'\n'+anchor)
    data['ArmCpu.cpp']=one(src,'  denali_match_stop(mapped ? 146 : 147);',
        '  if (!mapped) denali_match_stop(147);\n  denali_startup_mark(146);\n  denali_ssd_observe();')
    hdr=one(data['denali_interval.h'],'step <= 150','step <= 175')
    data['denali_interval.h']=one(hdr,'    if (step >= 138) {',TILES)
    data['arm_init.c']=one(data['arm_init.c'],'(!sample && step > 150)','(!sample && step > 175)')
    hook='    if ((step >= 46 && step <= 49) || denali_interval_step(step))'
    data['denali_return.inc']=one(data['denali_return.inc'],hook,PACK+hook)
    return data


def build():
    require(os.geteuid() and shutil.disk_usage(ROOT).free > 2 << 30,'private build space')
    data = sources()
    work = Path(tempfile.mkdtemp(prefix='ssd-xnu-field-',dir=ROOT/'build'))
    print(work.name,flush=True)
    dest = work/PROFILE
    dest.mkdir()
    (work/'tree').symlink_to(field.TREE,target_is_directory=True)
    env = dict(field.runtime.environment(),ZERO_AR_DATE='1')
    for k,v in data.items():
        (dest/k).write_text(v)
    library = archive(dest,env)
    for name in ('IOPlatformExpert',*UNITS):
        cmd = parent.recipe(False,name,dest)
        cmd[-1] = one(cmd[-1],'/denali/root-loop','/denali/ssd-xnu')
        execute(dest,name,cmd,IO if name=='IOPlatformExpert' else field.OBJ/'osfmk/DEVELOPMENT',env)
        os.utime(cmd[4], (1577836800,1577836800))
    rows = parent.changes(False,dest)
    (dest/'link.filelist').write_text('\n'.join(rows)+'\n')
    old = root.FIELD/PROFILE
    link = [v.replace(str(old)+'/',str(dest)+'/') for v in json.loads((old/'link.argv.json').read_bytes())]
    before = '-Wl,-force_load,'+str(RECIPE.parent/'libArmCpu.a')
    require(link.count(before)==1 and link[link.index('-o')+1]==str(dest/'mach.development.bcm2837') and
            '-Wl,-map,'+str(dest/'mach.development.map') in link and str(dest/'link.filelist') in link,
            'unisolated link')
    link[link.index(before)] = '-Wl,-force_load,'+str(library)
    execute(dest,'link',link,field.TREE,env)
    native = dest/'mach.development.bcm2837'
    seal = field.TREE/'scripts/seal-source-crypto-kernel.py'
    require(sha(seal)==sha(check('core')/'scripts/seal-source-crypto-kernel.py'),'different build tool')
    subprocess.run([sys.executable,'-B',seal,native],check=True,cwd=field.TREE,env=env,timeout=120)
    field.collection.build(work,PROFILE,*field.collection.inputs(False))
    image = layout.fileset(work)
    item = json.loads(image.with_name('verified.json').read_bytes())
    require(sha(image)==item['sha256'] and sha(native)==item['native_sha256'] and
            sha(image.with_name('kernel.macho.trustcache'))==layout.STOCK and
            item['members']==80 and item['bytes']==0x8804000 and item['text_delta']==0x4648000 and
            item['missing']==item['stubbed']==item['branches']==0,'unexpected field image')
    print(item['entry'],item['sha256'],sha(dest/'mach.development.map'),members(rows),flush=True)


if __name__ == '__main__':
    require(len(sys.argv)==1,'single fixed field build')
    os.umask(0o077)
    build()
