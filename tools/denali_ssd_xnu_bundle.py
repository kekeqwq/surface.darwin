"""SSD04. Bind the SSD03 geometry to a manual, read-only post-EBS kernel register observation."""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import denali_ssd_xnu as build
import denali_match_map_bundle as baseline
import denali_matching_tcg as names
import denali_root_loop_evidence as previous
from denali_protection_usb import store
from denali_root_loop_bundle import PAYLOAD, gate, linked, loader, old, tcg, usb
from denali_root_loop_layout import ENTRY, FIRST, TTB, layout
from r0 import require, sha
from sources import ROOT

WORK = ROOT/'build/ssd-xnu-field-_cmr2xi_'
FOLDER = WORK/tcg.PROFILE
IMAGE = '01c208a94360287101486130d0ef75ab51c7f298eacbbd722089d83778d5a503'
MAP = '9a07d9ec0e7cd714c44459640ddfef4126d136f0b7d9831fe6091b53a3af7f65'
NATIVE = 'a959c96bda43eb706fc6a1f4d30f4ea6675612f589aeff57437b98043176895d'
LIB = '0e1379fb25b5111722b74769b091002954cbca627a8df1cccb4bbdea3f54ed98'
TITLE = 'SSD04 - XNU NVMe registers - read only'
DRIVER, STEM = 'SsdRegs.efi', 'ssd-regs.macho'
FILES = {PAYLOAD+n for n in (DRIVER, STEM, STEM+'.trustcache', STEM+'.adt')}
STOP = '_denali_match_stop'
IO_DESC = '__ZN18IOMemoryDescriptor19withPhysicalAddressEyyj'
EXTRA = (STOP,names.ARM,names.MAP_GIC,names.PROBE,names.MATCH,names.WORKER,names.DO_MATCH,
         names.CANDIDATE,names.JOB,names.REGISTER,names.VM,'_assert_wait','_thread_block','_kperf_init_early',IO_DESC)
SSD=('_denali_ssd_observe','__ZL8ssd_markjjj','__ZL8ssd_pageR10DenaliPagey','__ZL10ssd_finishjjj',
     '__ZL8ssd_loadmj','__ZL8ssd_linkm','__ZL7ssd_capmjj')
NAMES = (*linked.NAMES,*EXTRA,*SSD)
GUARD=ROOT/'probe/denali_ssd_guard.h'
GUARD_PIN='a83dd0e71a0929de32eb3100ad5d2c8852123ac4d5b81ab7434014dcbcac6741'
BUILDER = '20e1662a4eb0968dd68e284d10c25211f379e022d1faa592d049688f4b9401a9'


def symbols():
    path = FOLDER/'mach.development.map'
    lib = FOLDER/'armcpu/libArmCpu.a'
    require(sha(path)==MAP and sha(lib)==LIB and sha(FOLDER/'mach.development.bcm2837')==NATIVE and
            sha(layout.fileset(WORK))==IMAGE and sha(Path(build.__file__))==BUILDER, 'field inputs')
    text = path.read_text(errors='replace')
    libs = re.findall(r'^\[ *(\d+)\] (.*libArmCpu\.a\(ArmCpu\.o\))$',text,re.M)
    require(len(libs)==1 and libs[0][1]==str(lib)+'(ArmCpu.o)' and '_denali_window_' not in text and
            '_denali_sim_' not in text and '_denali_ec0_trial' not in text, 'driver or profile')
    keys = set(NAMES).union(*layout.NEEDED.values())
    mapped = {}
    for a,n,o,k in re.findall(r'^0x([A-F0-9]+)\s+0x([A-F0-9]+)\s+\[ *(\d+)\] (\S+)$',text,re.M):
        if k in keys:
            require(k not in mapped and (k not in (names.ARM,names.MAP_GIC,names.PROBE,*SSD) or o==libs[0][0]),
                    'duplicate or foreign body')
            mapped[k] = (int(a,16)-layout.VA,int(n,16))
    require(set(mapped)==keys and len(set(NAMES))==len(NAMES)==89,'missing symbol')
    return mapped


def firmware():
    pins=build.live.bundle.PINS
    require(sha(GUARD)==GUARD_PIN and all(sha(ROOT/k)==v for k,v in pins.items()),'other preflight code')
    source=(ROOT/'probe/denali_ssd_pci.inc').read_text()
    chunk=source[source.index('static int mcfg_read('):source.index('static void firmware_map(')]
    require(chunk.count('machine->')==2,'other ACPI reader')
    return build.one(GUARD.read_text(),'/* SSD03_MCFG */',chunk.replace('machine->','gST->'))


def bodies(img,syms,symbols):
    text=layout.segments(img,0x198000,2)['__TEXT_EXEC']
    checks=[]
    for name in symbols:
        off,n=syms[name]
        if name=='_set_mmu_ttb_alternate':
            n=32
        start=off+0x4648000
        require(n>0 and (name==linked.KLD or text[0]<=start<start+n<=text[0]+text[1]), 'body range '+name)
        checks.append((start,n,linked.span.digest(img[start:start+n])))
    return loader.bodies(img,checks),checks


def field():
    mapped=symbols()
    image=layout.fileset(WORK)
    before=layout.fileset(baseline.WORK)
    require(sha(before)==baseline.IMAGE and sha(image.with_name('kernel.macho.trustcache'))==layout.STOCK and
            all((FOLDER/k).read_text()==v for k,v in build.sources().items()),'field or trust input')
    a,b=before.read_bytes(),image.read_bytes()
    linked.lifetime(WORK,b,mapped)
    def at(k):
        return mapped[k][0]+0x4648000
    def body(k):
        return b[at(k):at(k)+mapped[k][1]]
    def call(k,off,target):
        layout.branch(b,at(k)+off,at(target))
    code=b[FIRST:FIRST+1644]
    prev=a[FIRST:FIRST+1644]
    require(code==prev[:108]+bytes.fromhex('de033091')+prev[112:] and
            linked.page(b,FIRST+104,30)==0x5293000 and at('_arm_init')==0x5293c00 and
            b[TTB:TTB+32]==a[TTB:TTB+32] and b[ENTRY:ENTRY+4]==a[ENTRY:ENTRY+4] and
            at('_set_mmu_ttb_alternate')==TTB,'other entry or bootstrap')
    layout.branch(b,ENTRY,FIRST,5)
    layout.branch(b,FIRST+1060,TTB+16)
    call(linked.INIT,0x3f0,linked.PROTECT)
    call(linked.HELPER,0x334,linked.COLD)
    require(body(linked.INIT)[0x3ec:0x3f0]==bytes.fromhex('26008052') and
            body(linked.HELPER)[0x2a8:0x2bc]==bytes.fromhex('c87a7cf8 a8feffb4 080101ca 68fea7b6 1f000014') and
            body(linked.COLD)[12:16]==bytes.fromhex('80ff37d4'),'local protection attributes changed')
    old.live.shared.validate_layout(b[:0x19a000],platform=True)
    tcg.parent.build.wide.local.nested(layout.segments(b,0,12),layout.segments(b,0x198000,2))
    mark = tcg.MARK
    call(mark,0x74,tcg.VM)
    call(STOP,0x14,mark)
    require(body(STOP)[12:20]==bytes.fromhex('df4f03d5 df3f03d5') and
            body(STOP)[24:]==bytes.fromhex('5f2003d5 ffffff17') and
            body(mark)[0x78:0x90]==bytes.fromhex('177418d5 df3f03d5 082038d5 1f0116eb 01010054 35421bd5') and
            body(mark)[0xa8:]==bytes.fromhex('5f2003d5 ffffff17'),'terminal mask, restore or WFE')
    layout.branch(b,at(names.PE)+0x2c,at(names.START),5)
    call(names.START,0x34,tcg.NUB)
    for off,target in ((0x18,mark),(0x1c,tcg.FACTORY),(0x2c,mark),(0x60,mark),(0x78,STOP)):
        call(tcg.NUB,off,target)
    require(len(body(tcg.NUB))==124 and body(tcg.NUB)[0x20:0x2c]==bytes.fromhex('604600f9 800200b4 80118052')
            and body(tcg.NUB)[0x58:0x60]==bytes.fromhex('10093fd7 a0118052'), 'root registration dispatch')
    for off,target in ((0x57c,names.PE),(0x584,mark),(0x594,names.VM),(0x59c,mark),(0x5a0,'_kperf_init_early'),
                       (0x5a8,mark),(0x5b8,'_assert_wait'),(0x5c8,'_thread_block'),(0x5d0,STOP)):
        call(names.BOOT,off,target)
    for off,target in ((0x1c,mark),(0x28,names.MAP_GIC),(0x34,mark),(0x38,SSD[0]),(0x40,STOP)):
        call(names.ARM,off,target)
    require(len(body(names.ARM))==68 and body(names.ARM)[0x30:0x34]==bytes.fromhex('40128052'),
            'other GIC call path')
    for off,target in ((0x52c,IO_DESC),(0x540,IO_DESC),(0x660,mark),(0x734,STOP)):
        call(names.MAP_GIC,off,target)
    call(SSD[3],36,STOP)
    layout.branch(b,at(SSD[1])+28,at(mark),5)
    require(body(SSD[4])==bytes.fromhex('5f2403d53ff003710801005428040012c80000350840218b'
                                      '9f3f03d5000140b99f3f03d5c0035fd600008012c0035fd6'),
            'other register load path')
    blocks,checks=bodies(b,mapped,NAMES)
    prior,original=bodies(a,baseline.symbols(),baseline.NAMES)
    template=build.live.bundle.CPU_WORK/'DarwinBoot.c'
    require(sha(template)=='78e9a711bafef0ed1dfd95e1eae09aebf270eeadce4fed43c08af58d3059f764','other loader')
    src=build.one(template.read_text(),loader.comparisons(prior,original),loader.comparisons(blocks,checks))
    src=build.one(src,loader.array('FirstCpuCode',prev),loader.array('FirstCpuCode',code))
    anchor='STATIC EFI_HANDLE  mImage;'
    src=build.one(src,anchor,anchor+'\n'+firmware())
    src=build.one(src,'XNU CPU MAP: terminal','SSD04 XNU REGISTERS: terminal')
    guard='  if (ImageSize != 0x8804000 || Kernel.Count != 10'
    src=build.one(src,guard,'''  {
    int check04 = ssd04_guard (mImage);
    if (check04) {
      Print (L"SSD04 STOP before handoff: check %d (1=PCI 2=MCFG 3=BAR)\\n", check04);
      Status = EFI_NOT_READY; ShadowLine = __LINE__; goto Fail;
    }
  }
'''+guard)
    require(src.count('sizeof (VmBody')==89 and src.count('XNU ENTRY: M within 30s')==1 and
            src.count('->ExitBootServices')==1 and src.count('0x5293c00')==1 and src.count('0x4b94488')==3,
            'missing guards')
    return src,code,blocks


def compile_field():
    require(os.geteuid() and len(sys.argv)==1, 'manual field build')
    inputs = field()
    dest = Path(tempfile.mkdtemp(prefix='ssd-xnu-bundle-', dir=ROOT/'build'))
    print(dest.name,flush=True)
    source,dll,efi = gate.link(dest,*inputs)
    image = layout.fileset(WORK)
    out = dest/'overlay'/PAYLOAD
    out.mkdir(parents=True)
    shutil.copyfile(dest/gate.DRIVER,out/DRIVER)
    subprocess.run(['/bin/cp','-c',image,out/STEM],check=True,timeout=30)
    shutil.copyfile(image.with_name('kernel.macho.trustcache'),out/(STEM+'.trustcache'))
    tree = old.method.tree(old.live.bounds.field_adt(old.ORIGINAL.read_bytes(),os.urandom(256)))
    old.fixed_tree(tree)
    require(tcg.gic.input_tree(tree)==(0x17000000,0x10000,0x17080000,0x300000,0x40000),'geometry')
    (out/(STEM+'.adt')).write_bytes(tree)
    payload = {k:sha(dest/'overlay'/k) for k in sorted(FILES)}
    require(payload[PAYLOAD+STEM]==IMAGE and payload[PAYLOAD+DRIVER]==efi and
            payload[PAYLOAD+STEM+'.trustcache']==layout.STOCK, 'candidate drift')
    store(dest/'verified.json',{'field':IMAGE,'map':MAP,'native':NATIVE,'cpu':LIB,'efi':efi,
          'inputs':{'builder':BUILDER,'bundle':sha(Path(__file__)),'board':build.PINS[build.live.OUTPUT],
                    'cpu_photo':build.PINS[build.live.CPU],'firmware_guard':GUARD_PIN},
          'loader_source':source,'loader_dll':dll,'files':payload,'entry':hex(ENTRY),'compared':len(inputs[2]),
          'labels':build.STEPS,'hardware_execution':False,'usb_staged':False,'ssd_register_reads':True,'ssd_commands':False,'dma':False,'media_writes':False})
    print(sha(dest/'verified.json'),efi,flush=True)


if __name__=='__main__':
    os.umask(0o077)
    compile_field()
