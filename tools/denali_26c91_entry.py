"""SSD08: bind the corrected 26C91 assembly, the initial VM limit and the EFI head together."""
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

import denali_26c91_bounds as bounds
import denali_26c91_driver as efi
import denali_26c91_linked as release
import denali_26c91_live as live
from denali_26c91_driver import ENTRY, FIRST, TTB, END, POOL, DELTA, marker, one, prior, old
from denali_ssd_xnu_bundle import NAMES, SSD, names, layout, tcg, PAYLOAD, gate, linked, loader, STOP, IO_DESC
from denali_ssd_file import usb,store
from r0 import require,sha
from sources import ROOT

HARDWARE='f89bfaf25a7d8789675eac2ae9d795496b0aaeccce6f42df2d38e2221a7a1531'
WORK=ROOT/'build/c91-bounds-8ymugzba'
FOLDER=WORK/tcg.PROFILE
IMAGE='84b4861981e23d3609f2992a13e3fc485221e4169152ff0cd803a9805bdb5349'
REPORT='eceb040c50aa7e16e5d7f93a68d29a2d6d8ee323ddf4190ccc26dff71d5a8ef6'
NATIVE='fba87c1f47d8257545dfdd2cfae984807f5ec64c0801859f239938a6f41f29a6'
MAP='488d8cff80b17e7c2f22eadc9a0f308e587b508dde40b8e18cef33e5aad38594'
DRIVER='SsdA91.efi'
STEM='ssd-a91.macho'
SWITCH=usb.MenuSwitch('ssd-a91',178)
TITLE='SSD08 - macOS 27.3.1 - XNU entry and NVMe'
FILES={usb.ACTIVE}|{PAYLOAD+k for k in (DRIVER,STEM,STEM+'.trustcache',STEM+'.adt')}
OPERANDS={636:(0x91401129,0x91405129),664:(0xf2a110eb,0xf2a1110b),784:(0xf101f0bf,0xf10230bf),
          1476:(0xf2a150e9,0xf2a15109),1496:(0xf2a1d0e9,0xf2a1d109)}


def inputs():
    receipt=live.WORK/'usb-readback.json'
    require(os.geteuid() and sha(live.OUTPUT)==HARDWARE and sha(live.receipt.OUTPUT)==live.USB and
            sha(receipt)==live.RAW and sha(Path(bounds.__file__))==
            '4f8468c3273e4b14d075f36cdbdf5363a9053515af1f9359b062bdeaa7c087ba' and
            sha(Path(efi.__file__))=='9c1faf70e50657c199cae4ee5f128d61b0505d5641ff873bff452bcf235187b4',
            'different tools or field results')
    before=json.loads(receipt.read_bytes())['read_only_remount_sha256']
    require(len(before)==SWITCH.prior_count and before[usb.ACTIVE]==sha(live.WORK/'overlay'/usb.ACTIVE) and
            set(before)&(FILES|{SWITCH.backup,SWITCH.pending})=={usb.ACTIVE} and
            before[PAYLOAD+efi.STEM]==release.IMAGE,'wrong previous media')
    return before


def menu():
    txt=(live.WORK/'overlay'/usb.ACTIVE).read_text()
    head,reader,field,*other=txt.split('[[entry]]')
    head=one(head,efi.DRIVER,DRIVER)
    field=one(field,'id = "ssd-c91"','id = "ssd-a91"')
    field=one(field,efi.STEM,STEM)
    field=one(field,'SSD07b - macOS 27.3.1 (26C91) XNU - NVMe',TITLE)
    result='[[entry]]'.join([head,field,reader,*other])
    data=tomllib.loads(result)
    require(data['boot']=={'timeout':-1,'default':'cpu-features'} and
            data['driver']==[{'path':'Payloads/'+DRIVER}] and data['entry'][0]['type']=='xnu' and
            data['entry'][0]['args']=='window-auto=0' and 'confirm' in data['entry'][0] and
            data['entry'][1]['id']=='ssd-ns7' and 'SsdNew.efi' not in result,'other menu')
    return result


def symbols():
    path = FOLDER/'mach.development.map'
    lib = prior.FOLDER/'armcpu/libArmCpu.a'
    require(sha(path)==MAP and sha(lib)==prior.LIB and sha(FOLDER/'mach.development.bcm2837')==NATIVE and
            sha(layout.fileset(WORK))==IMAGE and sha(Path(prior.build.__file__))==prior.BUILDER, 'field inputs')
    text = path.read_text(errors='replace')
    libs = re.findall(r'^\[ *(\d+)\] (.*libArmCpu\.a\(ArmCpu\.o\))$',text,re.M)
    require(len(libs)==1 and libs[0][1]==str(lib)+'(ArmCpu.o)' and '_denali_window_' not in text and
            '_denali_sim_' not in text and '_denali_ec0_trial' not in text, 'driver or profile')
    keys = set(NAMES).union(release.SYMS).union(*layout.NEEDED.values())
    mapped = {}
    for a,n,o,k in re.findall(r'^0x([A-F0-9]+)\s+0x([A-F0-9]+)\s+\[ *(\d+)\] (\S+)$',text,re.M):
        if k in keys:
            require(k not in mapped and (k not in (names.ARM,names.MAP_GIC,names.PROBE,*SSD) or o==libs[0][0]),
                    'duplicate or foreign body')
            mapped[k] = (int(a,16)-layout.VA,int(n,16))
    require(set(mapped)==keys and len(set(NAMES))==len(NAMES)==89,'missing symbol')
    return mapped


def field():
    image=layout.fileset(WORK)
    report=image.with_name('verified.json')
    template=live.WORK/'DarwinBoot.c'
    require(sha(report)==REPORT and sha(image.with_name('kernel.macho.trustcache'))==release.TRUST and
            sha(template)=='1cc50d7e3ff5db3fa6d3b699f6d16161ae7f88c333d6abaabfcb3a00ac0e9949' and
            all((FOLDER/k).read_text()==v for k,v in bounds.corrected().items()) and
            (FOLDER/'start.s').read_text()==bounds.assembler(),'other build sources')
    j=json.loads(report.read_bytes())
    require(j['sha256']==IMAGE and j['text_delta']==DELTA and j['bytes']==END and
            j['trust_sha256']==release.TRUST and j['missing']==j['stubbed']==j['branches']==0 and
            j['members']==80 and int(j['entry'],16)==layout.VA+ENTRY and j['native_sha256']==NATIVE,
            'other layout or unsupported branch')
    mapped=symbols()
    previous=release.symbols()
    with image.open('rb') as now, layout.fileset(release.WORK).open('rb') as before, \
         mmap.mmap(now.fileno(),0,access=mmap.ACCESS_READ) as b, \
         mmap.mmap(before.fileno(),0,access=mmap.ACCESS_READ) as a:
        return compare(template.read_text(),a,b,mapped,previous)


def compare(src,a,b,mapped,previous):
    loc=efi.layout_check(b,mapped)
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
    checks=[(*loc[k],linked.span.digest(body(k))) for k in NAMES]
    blocks=loader.bodies(b,checks)
    for off,pair in OPERANDS.items():
        require(tuple(struct.unpack_from('<I',blob,off)[0] for blob in (prev,code))==pair,'unexpected assembly delta')
    oldloc=efi.layout_check(a,previous)
    original=[(p,n,linked.span.digest(a[p:p+n])) for p,n in (oldloc[k] for k in NAMES)]
    prior_blocks=loader.bodies(a,original)
    src=one(src,loader.comparisons(prior_blocks,original),loader.comparisons(blocks,checks))
    src=one(src,loader.array('FirstCpuCode',prev),loader.array('FirstCpuCode',code))
    src=one(src,'SSD07 26C91 XNU REGISTERS','SSD08 26C91 XNU ENTRY')
    src=one(src,'SSD07 STOP before handoff','SSD08 STOP before handoff')
    src=one(src,'photograph both top rows near top left.','photograph full top edge, including left two squares.')
    require(src.count('sizeof (VmBody')==89 and src.count('XNU ENTRY: M within 30s')==1 and
            src.count('->ExitBootServices')==1 and src.count(hex(ENTRY))==3 and
            src.count('ssd04_guard (mImage)')==1 and src.count(str(efi.USED))==1 and
            src.count(str(efi.HEAD))==1,'missing field guards')
    return src,code,blocks


def dispatch():
    # The framebuffer was checked in the boot window and again here. Only use
    # these two 36px squares, above the kernel's first row (y=64).
    src=gate.DISPATCH.read_text()
    anchor='    enum marker_action action = denali_marker_gate(r);'
    return one(src,anchor,r'''    if (video!=0xe4800000ULL || bytes<11520ULL*1920 || r->gop.stride_pixels!=2880 ||
        r->gop.width!=2880 || r->gop.height!=1920 || r->gop.format!=1) return;
    volatile UINT32 *fb=(volatile UINT32 *)(UINTN)video;
    for (UINTN y=12;y<48;y++) for (UINTN x=16;x<52;x++) {
        fb[2880*y+x]=0xffffb000;
        fb[2880*y+x+48]=0xff000000;
    }
    __asm__ volatile("dsb sy" ::: "memory");
    enum marker_action action = denali_marker_gate(r);
    if (action==MARKER_ENTER) {
        for (UINTN y=12;y<48;y++) for (UINTN x=64;x<100;x++) fb[2880*y+x]=0xff20e040;
        __asm__ volatile("dsb sy" ::: "memory");
    }''')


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
            'entry':hex(ENTRY),'top_offset':hex(efi.USED),'head':hex(efi.HEAD),'last_pages':140,
            'assembly_change_offsets':sorted(OPERANDS),'compared':89,'builder':sha(Path(__file__)),
            'loader':sha(work/'DarwinBoot.c'),'position_squares':sha(work/gate.DISPATCH.name),
            'hardware_execution':False,'ssd_commands':False,'disk_erase':False,'install_ready':False}


def build():
    inputs()
    work=Path(tempfile.mkdtemp(prefix='ssd-a91-',dir=ROOT/'build'))
    print(work.name,flush=True)
    stage(work)
    (work/'overlay'/usb.ACTIVE).write_text(menu())
    store(work/'verified.json',manifest(work))
    print(sha(work/'verified.json'),flush=True)


if __name__=='__main__':
    os.umask(0o077)
    build()
