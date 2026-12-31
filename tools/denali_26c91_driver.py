"""Bind the 26C91 file layout to the original S159 observer. Only compile the ARM64 field driver."""
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess

import collection
import denali_26c91_linked as release
import denali_ssd_xnu_bundle as prior
from denali_26c91_linked import WORK, FOLDER, NAMES, SSD, names, layout, tcg, DELTA, ENTRY, END
from denali_ssd_xnu_bundle import PAYLOAD, gate, linked, loader, old, STOP, IO_DESC
from denali_ssd_xnu import one
from r0 import require, sha
from sources import ROOT

PIN='2a2bcac885ed246e6448f6dcc9f2d11f5473b23fbed4775a6c344630990c745a'
SOURCE=ROOT/'build/ssd-xnu-bundle-3xa5ow62/DarwinBoot.c'
SRC='267ffa61ddb3df1b2557b0d9045ff65ab82e24eaf13bc352d5edadc12d7a20e9'
DRIVER='SsdC91.efi'
STEM='ssd-c91.macho'
FILES={PAYLOAD+k for k in (DRIVER,STEM,STEM+'.trustcache',STEM+'.adt')}
FIRST=0x4ba205c
TTB=0x4ba85d8
POOL=0xddb000
COPIED=137052160
TRUST_BYTES=451480
USED=END+0x4000+((TRUST_BYTES+16383)&-16384)
HEAD=USED+(96<<20)


def layout_check(b,mapped):
    require(len(b)==END and struct.unpack_from('<4I',b,12)==(12,94,6840,0) and
            struct.unpack_from('<4I',b,0x198000)==(0xfeedfacf,0x100000c,0xc0000002,2) and
            struct.unpack_from('<2I',b,0x198010)==(26,6112),'Mach-O header')
    segs,inners=[],[]
    for cmd,pos,n in collection.commands(b,0,12):
        if cmd==0x19:
            va,span,off,size=struct.unpack_from('<4Q',b,pos+24)
            require(va==layout.VA+off and span==size>0 and not ((size|off)&16383),'invalid mapping')
            segs.append((off,off+size))
        if cmd==0x80000035:
            va,off,name=struct.unpack_from('<QQI',b,pos+8)
            require(32<=name<n and va==layout.VA+off,'fileset entry')
            if b[pos+name:pos+n].split(b'\0',1)[0]==b'com.apple.kernel':
                inners.append(off)
    segs.sort()
    require(len(segs)==10 and segs[0][0]==0 and segs[-1][1]==END and inners==[0x198000] and
            sum(y-x for x,y in segs)==COPIED and all(a[1]<=z[0] for a,z in zip(segs,segs[1:])),
            'copy intervals')
    native=layout.segments((FOLDER/'mach.development.bcm2837').read_bytes(),0,2)
    inner=layout.segments(b,inners[0],2)
    lo,span=layout.segments(b,0,12)['__PRELINK_TEXT']
    first,n=inner['__TEXT']
    require(lo<first<first+n<lo+span and (lo,span,first,n)==(0x8000,0xdbc000,0x198000,0x19c000),
            'expected fully nested kernel text')
    discarded=[inner[k] for k in ('__BOOTDATA','__KLD','__KLDDATA','__LINKEDIT')]
    places={}
    for seg,keys in (layout.NEEDED|{'__KLD':(linked.KLD,)}).items():
        if seg=='__TEXT_EXEC':
            keys=set(keys).union(NAMES,release.SYMS)-{linked.KLD}
        for k in keys:
            off,count=mapped[k]
            rel=off-native[seg][0]
            here=inner[seg][0]+rel
            if k=='_set_mmu_ttb_alternate':
                require(count==16 and here==TTB,'page table code')
                count=32
            require(0<=rel<=min(native[seg][1],inner[seg][1])-count and count>0 and
                    any(a<=here<here+count<=z for a,z in segs),'missing from copied segment '+k)
            if seg!='__KLD':
                require(all(here+count<=a or here>=a+n for a,n in discarded),'released body '+k)
            if seg in ('__TEXT_EXEC','__KLD'):
                require(here==off+DELTA,'text rebase '+k)
            places[k]=(here,count)
    require(places['_bootstrap_pagetables']==(POOL,65536) and places['_const_boot_args']==(0xdd93a0,1152)
            and set(places)==set(mapped),'wrong pool or lifetime')
    return places


def field():
    require(sha(release.OUTPUT)==PIN and json.loads(release.OUTPUT.read_bytes())==release.observed()
            and sha(SOURCE)==SRC and sha(Path(prior.__file__))=='50ee0a3f2a776b939eeefc4df3f17b3faf1e9501583406ed95092b3b287f26e4',
            'other release or loader')
    b=layout.fileset(WORK).read_bytes()
    mapped=release.symbols()
    loc=layout_check(b,mapped)
    previous=prior.symbols()
    a=layout.fileset(prior.WORK).read_bytes()

    def at(k):
        return loc[k][0]

    def body(k):
        return b[at(k):at(k)+loc[k][1]]

    def call(k,off,target):
        layout.branch(b,at(k)+off,at(target))

    code=b[FIRST:FIRST+1644]
    prev=a[prior.FIRST:prior.FIRST+1644]
    pages={40:(25,POOL),56:(0,END-0x8000),80:(0,END-0x10000),104:(30,at('_arm_init')&-4096),
           148:(0,0x198000),1176:(0,at('_const_boot_args')&-4096),1212:(0,0x5894000)}
    require({i for i in range(0,1644,4) if code[i:i+4]!=prev[i:i+4]}=={40,56,80,108,148,1176} and
            all(linked.page(b,FIRST+i,reg)==page for i,(reg,page) in pages.items()) and
            struct.unpack_from('<I',code,108)[0]==0x910003de|((at('_arm_init')&4095)<<10) and
            b[TTB:TTB+32]==a[prior.TTB:prior.TTB+32] and b[ENTRY:ENTRY+4]==a[prior.ENTRY:prior.ENTRY+4],
            'entry or bootstrap relocation')
    layout.branch(b,ENTRY,FIRST,5)
    layout.branch(b,FIRST+1060,TTB+16)
    call(linked.INIT,0x3f0,linked.PROTECT)
    call(linked.HELPER,0x334,linked.COLD)
    require(body(linked.INIT)[0x3ec:0x3f0]==bytes.fromhex('26008052') and
            body(linked.HELPER)[0x2a8:0x2bc]==bytes.fromhex('c87a7cf8 a8feffb4 080101ca 68fea7b6 1f000014') and
            body(linked.COLD)[12:16]==bytes.fromhex('80ff37d4'),'local protection attributes changed')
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
    checks=[(*loc[k],linked.span.digest(body(k))) for k in NAMES]
    blocks=loader.bodies(b,checks)
    prior_blocks,original=prior.bodies(a,previous,NAMES)
    src=one(SOURCE.read_text(),loader.comparisons(prior_blocks,original),'/* 26C91_CHECKS */')
    src=one(src,loader.array('FirstCpuCode',prev),loader.array('FirstCpuCode',code))
    for was,now,count in ((0x8804000,END,2),(prior.ENTRY,ENTRY,3),(prior.FIRST,FIRST,1),
                          (prior.ENTRY&-4096,ENTRY&-4096,1),(0x4b9b000,(TTB&-4096)-4096,1),
                          (prior.TTB,TTB,1),(0xdd7000,POOL,1)):
        require(src.count(hex(was))==count,'unexpected reference to '+hex(was))
        src=src.replace(hex(was),hex(now))
    for key,was,now in (('Used',143097856,USED),('HeadSize',243761152,HEAD),
                        ('Copied',136986624,COPIED),('TrustCacheSize',451264,TRUST_BYTES)):
        src=one(src,f'{key} != {was}',f'{key} != {now}')
    src=one(src,'SSD04 XNU REGISTERS: terminal','SSD07 26C91 XNU REGISTERS: terminal')
    src=one(src,'SSD04 STOP before handoff','SSD07 STOP before handoff')
    src=one(src,'/* 26C91_CHECKS */',loader.comparisons(blocks,checks))
    require(src.count('sizeof (VmBody')==89 and src.count('XNU ENTRY: M within 30s')==1 and
            src.count('->ExitBootServices')==1 and src.count(hex(ENTRY))==3 and
            src.count('ssd04_guard (mImage)')==1 and '0x4b94488' not in src,'missing guard')
    return src,code,blocks


def marker():
    src=gate.gate()
    for was,now in ((prior.ENTRY,ENTRY),(0x8804000,END),(0xe878000,HEAD)):
        src=one(src,hex(was),hex(now))
    return src


def link(work, src, code, blocks):
    old = gate.old
    shadow = old.driver.shadow
    _, make, flags, includes = shadow.build_inputs()
    entry = shadow.MODULE/'OUTPUT/Entry.obj'
    require(sha(entry) == old.driver.marker_live.ENTRY and not any(work.iterdir()), 'other EFI inputs')
    path, pe = work/'DarwinBoot.c', work/'VmDisplay.dll'
    with path.open('x') as f:
        f.write(src)
    local = work/gate.GATE.name
    with local.open('x') as f:
        f.write(marker())
    raw, symbols, _ = shadow.link_driver(pe, path, make, flags, includes,
        ['-DDENALI_FIELD_HEAD=1', '-DDENALI_FIELD_TAIL=1', '-DDENALI_FIRST_CPU_ONLY=1'],
        [local, gate.DISPATCH], [entry])
    require(code in raw and all(block in raw for block in blocks) and 'XNU ENTRY: M within 30s'.encode('utf-16le') in raw
            and all(key in symbols for key in ('denali_marker_gate', 'denali_marker_dispatch', 'DarwinEnter')),
            'missing EFI guards')
    old.gic.convert(old.GENFW, pe, work/DRIVER)
    final = (work/DRIVER).read_bytes()
    require(code in final and all(block in final for block in blocks), 'GenFw lost comparison bytes')
    return sha(path), sha(pe), sha(work/DRIVER)


def stage(work):
    source,dll,efi=link(work,*field())
    out=work/'overlay'/PAYLOAD
    out.mkdir(parents=True)
    image=layout.fileset(WORK)
    shutil.copyfile(work/DRIVER,out/DRIVER)
    subprocess.run(['/bin/cp','-c',image,out/STEM],check=True,timeout=30)
    shutil.copyfile(image.with_name('kernel.macho.trustcache'),out/(STEM+'.trustcache'))
    tree=old.method.tree(old.live.bounds.field_adt(old.ORIGINAL.read_bytes(),os.urandom(256)))
    old.fixed_tree(tree)
    require(len(tree)==11592 and tcg.gic.input_tree(tree)==(0x17000000,0x10000,0x17080000,0x300000,0x40000),
            'different field ADT')
    (out/(STEM+'.adt')).write_bytes(tree)
    require(sha(out/STEM)==release.IMAGE and sha(out/(STEM+'.trustcache'))==release.TRUST and
            sha(out/DRIVER)==efi and sha(work/'DarwinBoot.c')==source and sha(work/'VmDisplay.dll')==dll,
            'incomplete field packet')
