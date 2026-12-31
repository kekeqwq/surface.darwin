"""Bind the single field kernel to a private EFI loader. No guest, USB or firmware execution."""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import denali_match_map as build
import denali_matching_tcg as names
import denali_root_loop_evidence as previous
from denali_protection_usb import store
from denali_root_loop_bundle import PAYLOAD, gate, linked, loader, old, tcg, usb
from denali_root_loop_layout import ENTRY, FIRST, TTB, layout
from r0 import require, sha
from sources import ROOT

WORK = ROOT/'build/match-map-field-u042mw_y'
FOLDER = WORK/tcg.PROFILE
IMAGE = '0b3fd53e6159531e77c97cbff202cca9f4afaefa92940ba4623bc37ce1f99d6b'
MAP = '0f88b28f47e98b89ccb8fb1bcf523beed087f8d1edc1a3e2b121c744e5c288fb'
NATIVE = 'd459f211f26249101c75a995e18a1d318a239043167f604bb9b1f24761cabab2'
LIB = 'f54192b8f18a481aba0ec416b22fd37e23d8a35971ef9ef4f876984d08fce10f'
TITLE = 'Denali XNU CPU map - terminal test'
DRIVER, STEM = 'CpuMap.efi', 'cpu-map.macho'
FILES = {PAYLOAD+n for n in (DRIVER, STEM, STEM+'.trustcache', STEM+'.adt')}
STOP = '_denali_match_stop'
IO_DESC = '__ZN18IOMemoryDescriptor19withPhysicalAddressEyyj'
EXTRA = (STOP,names.ARM,names.MAP_GIC,names.PROBE,names.MATCH,names.WORKER,names.DO_MATCH,
         names.CANDIDATE,names.JOB,names.REGISTER,names.VM,'_assert_wait','_thread_block','_kperf_init_early',IO_DESC)
NAMES = (*linked.NAMES,*EXTRA)
BUILDER = '2ea3d260e3b9a480de0f11bbc40e43ca75414096ee2d46e75bd388ce4f062f44'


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
            require(k not in mapped and (k not in (names.ARM,names.MAP_GIC,names.PROBE) or o==libs[0][0]),
                    'duplicate or foreign body')
            mapped[k] = (int(a,16)-layout.VA,int(n,16))
    require(set(mapped)==keys and len(set(NAMES))==len(NAMES)==82,'missing symbol')
    return mapped


def field():
    mapped = symbols()
    image = layout.fileset(WORK)
    prior = layout.fileset(tcg.FIELD)
    require(sha(prior)==tcg.IMAGE and sha(image.with_name('kernel.macho.trustcache'))==layout.STOCK and
            all((FOLDER/k).read_text()==v for k,v in build.sources().items()),'field source or trustcache mismatch')
    a,b = prior.read_bytes(),image.read_bytes()
    linked.lifetime(WORK,b,mapped)
    def at(k):
        return mapped[k][0]+0x4648000
    def body(k):
        return b[at(k):at(k)+mapped[k][1]]
    def call(k,off,target):
        layout.branch(b,at(k)+off,at(target))

    code = b[FIRST:FIRST+1644]
    prev = a[FIRST:FIRST+1644]
    require(linked.span.digest(prev)==linked.FIRST_PIN and
            {i for i in range(0,1644,4) if code[i:i+4]!=prev[i:i+4]}=={104,108} and
            linked.page(b,FIRST+104,30)==at('_arm_init') & -4096 and
            int.from_bytes(code[108:112],'little')==0x910003de | ((at('_arm_init') & 4095)<<10) and
            at('_arm_init')==0x5293260 and b[TTB:TTB+32]==a[TTB:TTB+32] and
            b[ENTRY:ENTRY+4]==a[ENTRY:ENTRY+4] and at('_set_mmu_ttb_alternate')==TTB, 'other boot CPU program')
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
    for off,target in ((0x1c,mark),(0x28,STOP),(0x30,names.MAP_GIC),(0x40,STOP)):
        call(names.ARM,off,target)
    require(len(body(names.ARM))==68 and body(names.ARM)[0x20:0x28]==bytes.fromhex('740000b5 60128052') and
            body(names.ARM)[0x34:0x40]==bytes.fromhex('1f000071 48128052 0015881a'), 'unexpected CPU start or selector')
    for off,target in ((0x52c,IO_DESC),(0x540,IO_DESC),(0x660,mark),(0x734,STOP)):
        call(names.MAP_GIC,off,target)
    require(body(names.MAP_GIC)[0x664:0x680]==bytes.fromhex(
            '486f40f9 09fd9f52 0801098b 080140b9 080d1c12 1fc10071 a1050054') and
            body(names.MAP_GIC)[0x730:0x734]==bytes.fromhex('20128052'),'other version load or reject')
    checks = []
    text = layout.segments(b,0x198000,2)['__TEXT_EXEC']
    for k in NAMES:
        n = 32 if k=='_set_mmu_ttb_alternate' else mapped[k][1]
        start = at(k)
        require(n>0 and (k==linked.KLD or text[0]<=start<start+n<=text[0]+text[1]), 'body outside text: '+k)
        checks.append((start,n,linked.span.digest(b[start:start+n])))
    blocks = loader.bodies(b,checks)
    orig = linked.bodies(a,tcg.symbols(tcg.FIELD,linked.NAMES))
    template = previous.WORK/'DarwinBoot.c'
    require(sha(template)==previous.bundle.LOADER and len(blocks)==82,'firmware template')
    src = build.one(template.read_text(),loader.comparisons(loader.bodies(a,orig),orig),loader.comparisons(blocks,checks))
    src = build.one(src,loader.array('FirstCpuCode',prev),loader.array('FirstCpuCode',code))
    src = build.one(src,'XNU ROOT LOOP: terminal','XNU CPU MAP: terminal')
    require(src.count('sizeof (VmBody')==82 and src.count('XNU ENTRY: M within 30s')==1 and
            src.count('->ExitBootServices')==1 and src.count('0x5293260')==1 and src.count('0x4b94488')==3,
            'missing guards')
    return src,code,blocks


def compile_field():
    require(os.geteuid() and len(sys.argv)==1, 'manual field build')
    inputs = field()
    dest = Path(tempfile.mkdtemp(prefix='match-map-bundle-', dir=ROOT/'build'))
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
          'inputs':{'builder':BUILDER,'bundle':sha(Path(__file__)),'board':build.PINS[build.live.OUTPUT]},
          'loader_source':source,'loader_dll':dll,'files':payload,'entry':hex(ENTRY),'compared':len(inputs[2]),
          'labels':build.STEPS,'hardware_execution':False,'usb_staged':False,'ssd_access':False})
    print(sha(dest/'verified.json'),efi,flush=True)


if __name__=='__main__':
    os.umask(0o077)
    compile_field()
