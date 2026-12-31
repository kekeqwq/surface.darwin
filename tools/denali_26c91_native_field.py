"""Bind the Surface SSD09 26C91 image, five private DMA pages and manual test-file entry."""
import json
import mmap
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
import tomllib

import collection
import denali_26c91_native as driver
import denali_26c91_entry as initial
import denali_26c91_driver as efi
import denali_26c91_linked as release
import denali_26c91_entry_live as live
from denali_26c91_driver import ENTRY, FIRST, TTB, POOL, DELTA, one, prior, old
from denali_ssd_xnu_bundle import NAMES as BEFORE, SSD, names, layout, tcg, PAYLOAD, gate, linked, loader, STOP, IO_DESC
from denali_ssd_file import usb,store
from r0 import require,sha
from sources import ROOT

HARDWARE='e77c1f01d4a994b7000396f006684d107d0c3e65c3505b31b524e497859fe84b'
WORK=ROOT/'build/c91-nvme-yvqmz34h'
FOLDER=WORK/tcg.PROFILE
IMAGE='0d9b95d251feb78b649a034235ff7a4aabcdab4242b8a7c9348db1f756b62a79'
REPORT='b17aefa2da144e1216eda176602a2de9f4d079695e7ab37e886127087bdde967'
NATIVE='55c0152304561b8c7120c65c5054d0af0ef3ed0d925c22a7a20eb406853ab831'
MAP='b1dedc3d2f33dc1018c0e9a3e59871b946b6a98c19dd75f5cd7e49802d83bf4f'
LIB='9d951c7274d58c4d45e19c900edc6fb87daf85a0bda4b4a1dd17c923437427e5'
DRIVER='SsdR91.efi'
STEM='ssd-r91.macho'
SWITCH=usb.MenuSwitch('ssd-r91',183)
TITLE='SSD09 - XNU NVMe - test file 4 KiB R/W + restore'
FILES={usb.ACTIVE}|{PAYLOAD+k for k in (DRIVER,STEM,STEM+'.trustcache',STEM+'.adt')}
END=0x8818000
USED=END+efi.USED-efi.END
HEAD=USED+(96<<20)
COPIED=137084928
ARENA=0x58b7000
IORT=ROOT/'build/ssd-c91-nfxjawkw/iort06.h'
GUARD=ROOT/'probe/denali_ssd_native_guard.h'
QUEUE=('_denali_ssd_native',*('__ZN5ssd094Host'+k for k in
    ('7acquireEv','8identifyEv','3gptEv','6extentEv','8exerciseEv','4stopEv','6submitEjjjjjjj',
     '6headerEb','8fat_nextEjjjRj','8originalEv')),
    *('__ZNK5ssd094Host'+k for k in ('6deviceEj','11valid_pagesEv','4idleEv','10wait_readyEj','9addressesEv','5readyEv')),
    *('__ZN5ssd09L'+k for k in ('8writableEmy','5put32Emj','7commandEmj','7patternEjjb','3crcEjjb')))
NAMES=(*BEFORE,*QUEUE)
ARENA_KEY='_denali_ssd_arena'
OPERANDS={56:(0xd001e340,0xd001e360),80:(0xd001e300,0xd001e320),
          104:(0xb00037fe,0x9000381e),108:(0x9133a3de,0x913fb3de),
          636:(0x91405129,0x91406129),660:(0xd290000b,0xd298000b),
          784:(0xf10230bf,0xf10240bf),1472:(0xd2900009,0xd2980009)}


def inputs():
    driver.initial_state()
    require(os.geteuid() and sha(live.OUTPUT)==HARDWARE and sha(live.receipt.OUTPUT)==live.USB and
            sha(live.WORK/'usb-readback.json')==live.RAW and sha(driver.BODY)==
            '85303b03a3a810731aa647bf959dbb822ff8791f9fffde98f062925f81412174' and
            sha(GUARD)=='fa9fc2ccb45b5185073876839758365746e1af2cb1342d166e28c6b8007c50d9' and
            sha(IORT)=='2ba9ec8365e6534d0474ef0deadafb1c92f643333ac2098f003005c5d8fb24f4',
            'different prior media, photo or native sources')
    prior_photo=json.loads(live.OUTPUT.read_bytes())
    require(prior_photo['frame']['observation']['words']==['d30c1133','00460001','ff9fd76b'] and
            prior_photo['exit_boot_services_verified'] and prior_photo['kernel_sha256']==initial.IMAGE,
            'other XNU observation')
    before=json.loads((live.WORK/'usb-readback.json').read_bytes())['read_only_remount_sha256']
    require(len(before)==SWITCH.prior_count and before[usb.ACTIVE]==sha(live.WORK/'overlay'/usb.ACTIVE) and
            set(before)&(FILES|{SWITCH.backup,SWITCH.pending})=={usb.ACTIVE} and
            before[PAYLOAD+initial.STEM]==initial.IMAGE,'wrong previous media')
    return before


def menu():
    txt=(live.WORK/'overlay'/usb.ACTIVE).read_text()
    result=one(txt,initial.DRIVER,DRIVER)
    result=one(result,'id = "ssd-a91"','id = "ssd-r91"')
    result=one(result,initial.STEM,STEM)
    result=one(result,initial.TITLE,TITLE)
    result=one(result,'Exit UEFI for a single-CPU diagnostic. Manual power off required. Continue?',
               'XNU will write and restore 4 KiB in internal DNA4C75E.BIN. Power off after S198 or S199. Continue?')
    data=tomllib.loads(result)
    require(data['boot']=={'timeout':-1,'default':'cpu-features'} and
            data['driver']==[{'path':'Payloads/'+DRIVER}] and data['entry'][0]['type']=='xnu' and
            data['entry'][0]['args']=='window-auto=0' and 'DNA4C75E.BIN' in data['entry'][0]['confirm'] and
            data['entry'][1:]==tomllib.loads(txt)['entry'][1:] and 'SsdNew.efi' not in result,'other menu')
    return result


def marker():
    src=one(efi.marker(),hex(efi.END),hex(END))
    return one(src,hex(efi.HEAD),hex(HEAD))


def protection(src):
    anchor='static int mcfg_read('
    src=one(src,anchor,IORT.read_text()+'\n'+anchor)
    src=one(src,'    unsigned seen=0, count6=0;','''    struct route05 route={0};
    if (read_iort05(map,x,length,&route)!=4 || route.found!=1 || route.hits!=1 ||
        route.coherent!=1 || route.bits!=40 || route.destination!=4 || route.sid!=0x60100 ||
        route.base!=0x15400000ULL || route.flags!=1 || route.model!=0) return 0;
    unsigned seen=0, count6=0;''')
    src=one(src,'static int ssd_bar(EFI_HANDLE image) {',GUARD.read_text()+
            '\nstatic int ssd_bar(EFI_HANDLE image,UINT64 arena) {')
    anchor='                if (gBS->FreePool(mem)!=EFI_SUCCESS) ok=0;'
    src=one(src,anchor,anchor+'\n                if (ok && arena) ok=ssd09_pages(io,arena);')
    src=one(src,'if (!ssd_bar(image))','if (!ssd_bar(image,0))')
    anchor='  ZeroMem ((VOID *)(UINTN)Address, (UINTN)Used);'
    src=one(src,anchor,anchor+f'''
  if (Address!=0x880004000ULL || ssd09_quarantine ||
      !ssd_bar(mImage,Address+{ARENA:#x})) {{
    Print (L"SSD09 STOP DMA pages step %u bus %lx quarantine %u\\n",
           (UINT32)ssd09_step,ssd09_bus,(UINT32)ssd09_quarantine);
    Status = EFI_NOT_READY; ShadowLine = __LINE__; goto Fail;
  }}''')
    src=one(src,'  if (Address != 0) {\n    EFI_STATUS Released',
            '  if (Address != 0 && !ssd09_quarantine) {\n    EFI_STATUS Released')
    return src


def symbols():
    path = FOLDER/'mach.development.map'
    lib = FOLDER/'armcpu/libArmCpu.a'
    require(sha(path)==MAP and sha(lib)==LIB and sha(FOLDER/'mach.development.bcm2837')==NATIVE and
            sha(layout.fileset(WORK))==IMAGE and sha(Path(prior.build.__file__))==prior.BUILDER, 'field inputs')
    text = path.read_text(errors='replace')
    libs = re.findall(r'^\[ *(\d+)\] (.*libArmCpu\.a\(ArmCpu\.o\))$',text,re.M)
    require(len(libs)==1 and libs[0][1]==str(lib)+'(ArmCpu.o)' and '_denali_window_' not in text and
            '_denali_sim_' not in text and '_denali_ec0_trial' not in text, 'driver or profile')
    keys = {ARENA_KEY}.union(NAMES).union(release.SYMS).union(*layout.NEEDED.values())
    mapped = {}
    for a,n,o,k in re.findall(r'^0x([A-F0-9]+)\s+0x([A-F0-9]+)\s+\[ *(\d+)\] (\S+)$',text,re.M):
        if k in keys:
            require(k not in mapped and (k not in (names.ARM,names.MAP_GIC,names.PROBE,ARENA_KEY,*SSD,*QUEUE) or o==libs[0][0]),
                    'duplicate or foreign body')
            mapped[k] = (int(a,16)-layout.VA,int(n,16))
    require(set(mapped)==keys and len(set(NAMES))==len(NAMES)==111,'missing symbol')
    return mapped


def field():
    image=layout.fileset(WORK)
    report=image.with_name('verified.json')
    template=live.WORK/'DarwinBoot.c'
    require(sha(report)==REPORT and sha(image.with_name('kernel.macho.trustcache'))==release.TRUST and
            sha(template)=='73cf7f797cf7d58c132b29985308eca6b4f824fc6c74d6a5dfb89ac16377e019' and
            all((FOLDER/k).read_text()==v for k,v in driver.sources(END).items()),'other build sources')
    j=json.loads(report.read_bytes())
    require(j['sha256']==IMAGE and j['text_delta']==DELTA and j['bytes']==END and
            j['trust_sha256']==release.TRUST and j['missing']==j['stubbed']==j['branches']==0 and
            j['members']==80 and int(j['entry'],16)==layout.VA+ENTRY and j['native_sha256']==NATIVE,
            'other layout or unsupported branch')
    mapped=symbols()
    previous=initial.symbols()
    with image.open('rb') as now, layout.fileset(initial.WORK).open('rb') as before, \
         mmap.mmap(now.fileno(),0,access=mmap.ACCESS_READ) as b, \
         mmap.mmap(before.fileno(),0,access=mmap.ACCESS_READ) as a:
        return compare(template.read_text(),a,b,mapped,previous)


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
        if seg=='__DATA':
            keys=(*keys,ARENA_KEY)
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
    require(places[ARENA_KEY]==(ARENA,5*4096) and b[ARENA:ARENA+4]==b'DSN9' and
            b[ARENA+4:ARENA+5*4096]==bytes(5*4096-4) and (ARENA&4095)==0 and
            ARENA+5*4096<=END and HEAD==0xe88c000,'wrong arena or placement')
    return places


def compare(src,a,b,mapped,previous):
    loc=layout_check(b,mapped)
    def at(k):
        return loc[k][0]

    def body(k):
        return b[at(k):at(k)+loc[k][1]]

    def call(k,off,target):
        layout.branch(b,at(k)+off,at(target))

    code=b[FIRST:FIRST+1644]
    prev=a[FIRST:FIRST+1644]
    pages={40:(25,POOL),56:(0,END-0x8000),80:(0,END-0x10000),104:(30,at('_arm_init')&-4096),
           148:(0,0x198000),1176:(0,at('_const_boot_args')&-4096),1212:(0,0x5894000)}
    require({i for i in range(0,1644,4) if code[i:i+4]!=prev[i:i+4]}==set(OPERANDS) and
            all(linked.page(b,FIRST+i,reg)==page for i,(reg,page) in pages.items()) and
            struct.unpack_from('<I',code,108)[0]==0x910003de|((at('_arm_init')&4095)<<10) and
            b[TTB:TTB+32]==a[TTB:TTB+32] and b[ENTRY:ENTRY+4]==a[ENTRY:ENTRY+4],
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
    def targets(k):
        for off in range(at(k),at(k)+loc[k][1],4):
            op=struct.unpack_from('<I',b,off)[0]
            if (op>>26)==37:
                yield off+4*(((op&0x3ffffff)^0x2000000)-0x2000000)
    require(at(QUEUE[0]) in targets(SSD[0]) and
            all(at(k) in targets(QUEUE[0]) for k in QUEUE[1:7]) and
            at(QUEUE[7]) in targets(QUEUE[5]),'missing direct native call')
    checks=[(*loc[k],linked.span.digest(body(k))) for k in NAMES]
    blocks=loader.bodies(b,checks)
    for off,pair in OPERANDS.items():
        require(tuple(struct.unpack_from('<I',blob,off)[0] for blob in (prev,code))==pair,'unexpected assembly delta')
    oldloc=efi.layout_check(a,previous)
    original=[(p,n,linked.span.digest(a[p:p+n])) for p,n in (oldloc[k] for k in BEFORE)]
    prior_blocks=loader.bodies(a,original)
    src=one(src,loader.comparisons(prior_blocks,original),loader.comparisons(blocks,checks))
    src=one(src,loader.array('FirstCpuCode',prev),loader.array('FirstCpuCode',code))
    require(src.count(hex(efi.END))==2,'old image reference')
    src=src.replace(hex(efi.END),hex(END))
    for key,was,now in (('Used',efi.USED,USED),('HeadSize',efi.HEAD,HEAD),('Copied',efi.COPIED,COPIED)):
        src=one(src,f'{key} != {was}',f'{key} != {now}')
    src=one(src,'SSD08 26C91 XNU ENTRY','SSD09 26C91 XNU NVMe 4 KiB')
    src=one(src,'SSD08 STOP before handoff','SSD09 STOP before handoff')
    src=one(src,'XNU ENTRY: M within 30s = exit UEFI, run single CPU diagnostic; other key cancels.',
            'XNU ENTRY: M within 30s = write and restore 4 KiB in DNA4C75E.BIN. Other key cancels.')
    src=one(src,'photograph full top edge, including left two squares.',
            'wait for S198 or S199 then photograph full top edge.')
    src=protection(src)
    require(src.count('sizeof (VmBody')==len(NAMES) and src.count('XNU ENTRY: M within 30s')==1 and
            src.count('->ExitBootServices')==1 and src.count(hex(ENTRY))==3 and
            src.count('ssd04_guard (mImage)')==1 and src.count(str(USED))==1 and
            src.count(str(HEAD))==1 and 'SsdNew' not in src,'missing guards')
    return src,code,blocks


dispatch=initial.dispatch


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
    dispatch_c=work/gate.DISPATCH.name
    with dispatch_c.open('x') as f:
        f.write(dispatch())
    raw, symbols, _ = shadow.link_driver(pe, path, make, flags, includes,
        ['-DDENALI_FIELD_HEAD=1', '-DDENALI_FIELD_TAIL=1', '-DDENALI_FIRST_CPU_ONLY=1'],
        [local, dispatch_c], [entry])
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
    require(sha(out/STEM)==IMAGE and sha(out/(STEM+'.trustcache'))==release.TRUST and
            sha(out/DRIVER)==efi and sha(work/'DarwinBoot.c')==source and sha(work/'VmDisplay.dll')==dll,
            'incomplete field packet')


def manifest(work):
    inputs()
    overlay=work/'overlay'
    out=overlay/PAYLOAD
    files={k:sha(overlay/k) for k in sorted(FILES)}
    require((overlay/usb.ACTIVE).read_text()==menu() and files[PAYLOAD+DRIVER]==sha(work/DRIVER) and
            files[PAYLOAD+STEM]==IMAGE and files[PAYLOAD+STEM+'.trustcache']==release.TRUST and
            (work/gate.DISPATCH.name).read_text()==dispatch() and (work/gate.GATE.name).read_text()==marker(),
            'wrong startup files')
    tree=(out/(STEM+'.adt')).read_bytes()
    old.fixed_tree(tree)
    require(len(tree)==11592 and tcg.gic.input_tree(tree)==(0x17000000,0x10000,0x17080000,0x300000,0x40000),
            'different platform')
    return {'files':files,'manual_entries':[v['title'] for v in tomllib.loads(menu())['entry']],
            'observed':HARDWARE,'native':NATIVE,'map':MAP,'report':REPORT,
            'entry':hex(ENTRY),'top_offset':hex(USED),'head':hex(HEAD),'last_pages':144,
            'assembly_change_offsets':sorted(OPERANDS),'compared':len(NAMES),'builder':sha(Path(__file__)),
            'loader':sha(work/'DarwinBoot.c'),'position_squares':sha(work/gate.DISPATCH.name),
            'hardware_execution':False,'native_body':sha(driver.BODY),'dma_map_check':sha(GUARD),
            'dma_pages':5,'arena_offset':hex(ARENA),'efi_maps_released_before_exit':True,
            'requests':['controller reset','Identify','polled queues','GPT','FAT32','read 64 KiB',
                        '4 KiB test write, flush, read, restore, flush, full file read','shutdown'],
            'sole_write_extent':{'nsid':1,'first_lba':0x80080,'last_lba':0x80087,'file':'DNA4C75E.BIN'},
            'disk_erase':False,'install_ready':False}


def build():
    inputs()
    work=Path(tempfile.mkdtemp(prefix='ssd-r91-',dir=ROOT/'build'))
    print(work.name,flush=True)
    stage(work)
    (work/'overlay'/usb.ACTIVE).write_text(menu())
    store(work/'verified.json',manifest(work))
    print(sha(work/'verified.json'),flush=True)


if __name__=='__main__':
    os.umask(0o077)
    build()
