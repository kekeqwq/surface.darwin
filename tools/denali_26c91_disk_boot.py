"""Pin the real disk boot inputs, load the owner policies and transfer control to ARM64 XNU."""
import hashlib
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

import adt
import collection
import denali_26c91_disk_kernel as kernel
import denali_26c91_native_field as base
import denali_26c91_data as data
import denali_26c91_installer as install
from denali_26c91_installer import esp,WORK,pack
from denali_26c91_native_field import layout,gate,one
from r0 import require,sha
from sources import ROOT

PROFILE=kernel.PROFILE
TEMPLATE=ROOT/'build/ssd-r91-2fygk5pq'
KERNEL=ROOT/'build/c91-root-_j00b011'
VERIFIED='b0d734d280c2aa6ed986500f35af19a22e313aa48486849d65235fc6c7a55c90'
MAP='707afe9948a26b45d3fd1d335ac02356018e0522b4c50aaf7931e543294fc0e4'
LOADER='3a7f3da78441d675eb37262a93d17d2fcff8ef7ad367b157555a4841bc9b1ff4'
ARGS=('window-auto=0 smp=0 armcpu-self-ipi=0 armcpu-spi-ipi=0 native-source-storage=1 '
      'sp11-nvme-root=1 native-vroot-cache=8 log=0 log-reserve=1024 data-persist=2 data-fua=1')
TITLE='macOS 27.3.1 26C91 - internal Samsung NVMe'
DRIVER='Sys91.efi'
STEM='System91.macho'
SEED='Data91.dbr'
TRUST=STEM+'.trustcache'
TREE=STEM+'.adt'
POLICY=STEM+'.vroot'
KEYS={'__DATA_CONST':('_bootstrap_pagetables',),'__DATA':('_denali_ssd_arena',),
      '__TEXT':('_verified_root_key',),
      '__TEXT_EXEC':('_start_first_cpu','_set_mmu_ttb_alternate','_denali_ssd_native','_denali_ssd_observe',
                     '_sp11NvmeRootRead4k','_sp11NvmeRootWrite4k','_sp11NvmeRootRange','_sp11NvmeRootGptCheck',
                     '_sp11NvmeRootSyncCache','_sp11NvmeRootStart','_native_source_storage_start',
                     '_native_owner_publish_boot_manifest','_native_verified_block_root_authorized',
                     '_native_ram_block_volume_seed','_native_verified_block_volume_device','_load_init_program',
                     '_denali_boot_ready','_bsd_init','_arm_vm_init','_machine_lockdown','_arm_vm_prot_finalize')}


def boot_files():
    image=layout.fileset(KERNEL)
    meta=json.loads(data.REPORT.read_text())
    require(sha(image.with_name('verified.json'))==VERIFIED and sha(KERNEL/PROFILE/'mach.development.map')==MAP and
            sha(TEMPLATE/'DarwinBoot.c')==LOADER and meta==data.inspect(data.DATA),'unreviewed disk inputs')
    v=json.loads(image.with_name('verified.json').read_text())
    policy=pack.vroot.OUT/pack.BUNDLE
    trust=image.with_name('kernel.macho.trustcache')
    require(v['bytes']==image.stat().st_size and sha(image)==v['sha256'] and v['members']==80 and v['closure']==87 and
            v['missing']==v['stubbed']==v['branches']==0 and int(v['base'],16)==layout.VA and
            v['native_sha256']==sha(KERNEL/PROFILE/'mach.development.bcm2837') and
            v['trust_sha256']==sha(trust)==base.release.TRUST and trust.stat().st_size==451480 and
            sha(policy)==json.loads(pack.vroot.EVIDENCE.read_text())['vrootb01_sha256'],'boot file set')
    return {STEM:image,TRUST:trust,SEED:data.DATA,POLICY:policy},v


def geometry(image,v):
    return measure(image,v,KERNEL,KEYS)


def measure(image,v,folder,keys_by_segment,recovery_sizes=None):
    recovery=recovery_sizes is not None
    # Translate native map symbols by their individual fileset segment.
    # Kext interleaving gives text, constants and writable data different slides.
    text=(folder/PROFILE/'mach.development.map').read_text(errors='replace')
    require('libArmCpu.a(ArmCpu.o)' in text and '_denali_sim_' not in text and
            '_denali_window_' not in text,'device selection')
    if recovery:
        require('libDenaliRoot.a(DenaliRecoveryDisk.late.o)' in text and
                'libDenaliRoot.a(NativeUfs.late.o)' not in text and
                'libDenaliRoot.a(RootAnchor.o)' not in text, 'recovery storage only')
    else:
        require('libDenaliRoot.a(RootAnchor.o)' in text and
                'libDenaliRoot.a(NativeUfs.late.o)' in text,'missing persistent storage')
    table={}
    keys=set().union(*keys_by_segment.values())
    cold=set(base.BEFORE) | set(base.release.SYMS)
    funcs={}
    for a,n,k in re.findall(r'^0x([A-F0-9]+)\s+0x([A-F0-9]+)\s+\[ *\d+\] (\S+)$',text,re.M):
        if k in cold:
            funcs[k]=int(a,16)-layout.VA,int(n,16)
        if k in keys:
            require(k not in table,'ambiguous symbol '+k)
            table[k]=int(a,16)-layout.VA,int(n,16)
    require(set(table)==keys,'missing '+str(keys-set(table)))
    native=layout.segments((folder/PROFILE/'mach.development.bcm2837').read_bytes(),0,2)
    with image.open('rb') as f,mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ) as b:
        spans,inner=[],[]
        for cmd,pos,n in collection.commands(b,0,12):
            if cmd==25:
                va,length,off,size=struct.unpack_from('<4Q',b,pos+24)
                require(va==layout.VA+off and length==size>0 and not ((size|off)&16383),'unexpected segment')
                spans.append((off,off+size))
            if cmd==0x80000035:
                va,off,name=struct.unpack_from('<QQI',b,pos+8)
                require(32<=name<n and va==layout.VA+off,'fileset member')
                if b[pos+name:pos+n].split(b'\0',1)[0]==b'com.apple.kernel':
                    inner.append(off)
        spans.sort()
        require(len(spans)==10 and spans[0][0]==0 and spans[-1][1]==len(b) and len(inner)==1 and
                all(a[1]<=z[0] for a,z in zip(spans,spans[1:])),'segment overlap')
        view=layout.segments(b,inner[0],2)
        places={}
        pages=set()
        for segment,names in keys_by_segment.items():
            for k in names:
                a,size=table[k]
                rel=a-native[segment][0]
                off=view[segment][0]+rel
                require(0<size and 0<=rel<=min(native[segment][1],view[segment][1])-size and
                        any(start<=off<off+size<=end for start,end in spans),'unmapped '+k)
                if segment=='__TEXT_EXEC':
                    require(a+v['text_delta']==off,'unsupported text slide')
                    pages.update(range(off&-4096,off+size,4096))
                places[k]=(off,size)
        pool,n=places['_bootstrap_pagetables']
        arena,m=places['_denali_ssd_arena']
        require(n==65536 and m==20480 and not ((arena|pool)&4095) and b[arena:arena+4]==b'DSN9'
                and not any(b[arena+4:arena+m]),'reserved pages')
        if not recovery:
            key,size=places['_verified_root_key']
            require(size==395 and b[key:key+size]==(pack.vroot.OUT/'OS/trusted-key.bin').read_bytes(),
                    'verified root key')
        first=places['_start_first_cpu'][0]
        entry=int(v['entry'],16)-layout.VA
        ttb=places['_set_mmu_ttb_alternate'][0]
        layout.branch(b,entry,first,5)
        # Recovery adds instructions to cross the 1 GiB boundaries of the bootstrap mappings.
        extra=48 if recovery else 0
        layout.branch(b,first+1060+extra,ttb+16)
        pages.update((first&-4096,(first+1643+extra)&-4096,entry&-4096,(ttb+31)&-4096))
        # Keep the other cold-path routines covered by the previous page checks.
        for a,n in funcs.values():
            off=a+v['text_delta']
            lower,count=view['__TEXT_EXEC']
            if lower<=off<lower+count:
                pages.update(range(off&-4096,off+n,4096))
        used,head,_=recovery_sizes(len(b)) if recovery else kernel.sizes(len(b),data.DATA.stat().st_size)
        return dict(entry=entry,first=first,ttb=ttb,entry_word=struct.unpack_from('<I',b,entry)[0],
                    end=len(b),used=used,head=head,pool=pool,arena=arena,code_pages=sorted(pages),
                    copied=sum(z-a for a,z in spans)),bytes(b[first:first+1644+extra])


def prop(name,blob):
    return struct.pack('<32sI',name.encode(),len(blob))+blob+bytes(-len(blob)%4)


def tree():
    original=base.old.method.tree(base.old.live.bounds.field_adt(base.old.ORIGINAL.read_bytes(),os.urandom(256)))
    base.old.fixed_tree(original)
    b=bytearray(original)
    nodes=adt.decode(b)
    require(len(b)==11592 and struct.unpack_from('<II',b,320)==(11,2) and struct.unpack_from('<II',b,10252)==(2,0)
            and b[408:664]==nodes['/chosen']['random-seed'] and
            list(nodes['/chosen/memory-map'])==['name','TrustCache'],'unexpected chosen properties')
    # Randomness is supplied after verification and never stored on the ESP.
    b[408:664]=bytes(256)
    vol=json.loads(pack.vroot.EVIDENCE.read_text())['volumes']['OS']['volume_uuid'].upper()
    xml=('<dict><key>IOProviderClass</key><string>IOMedia</string><key>IOPropertyMatch</key>'
         f'<dict><key>UUID</key><string>{vol}</string></dict></dict>\0').encode('ascii')
    selector=prop('root-matching',xml)
    struct.pack_into('<I',b,320,12)
    struct.pack_into('<I',b,10252,4)
    b[10360:10360]=prop('RootPolicies',bytes(16))+prop('PackedRAMDisk',bytes(16))
    b[10252:10252]=selector
    d=adt.decode(b)
    require(len(b)<=12288 and d['/chosen']['root-matching']==xml and
            'boot-manifest-hash' not in d['/chosen'] and 'boot-uuid' not in d['/chosen'] and
            set(d['/chosen/memory-map'])=={'name','RootPolicies','PackedRAMDisk','TrustCache'} and
            base.tcg.gic.input_tree(b)==(0x17000000,0x10000,0x17080000,0x300000,0x40000),'invalid tree')
    return bytes(b),len(selector)


def source(files,g,first,shift):
    # Hash all inputs before use and recompare all ten loaded intervals.
    # The handoff path only touches the preallocated map, head and framebuffer.
    hashes={k:sha(v) for k,v in files.items()}
    seed=files[SEED].stat().st_size
    src=(TEMPLATE/'DarwinBoot.c').read_text()
    src=one(src,'#include "denali_marker_confirm.h"','''#include "denali_26c91_entropy.h"
static int same(const void *x,const void *y,unsigned n) { return CompareMem(x,y,n)==0; }
#include "denali_26c91_hash.h"''')
    arrays=''.join('static '+install.arr(name,bytes.fromhex(hashes[key])) for key,name in
                   ((STEM,'KernelHash'),(TREE,'TreeHash'),(TRUST,'TrustHash'),(SEED,'DataHash'),(POLICY,'PolicyHash')))
    src=kernel.substitute(src,'STATIC CONST UINT8 FirstCpuCode[]', 'STATIC BOOLEAN Unprotected',
                          arrays+'static '+install.arr('FirstCpuCode',first))
    src=one(src,'  Status = ParseKernel (Image, ImageSize, &Kernel);',f'''  if (ImageSize != {g["end"]} || !qualify_sha() ||
      !hash_ok((CONST UINT8 *)Image,(unsigned)ImageSize,KernelHash)) {{
    Print(L"SYS91 STOP: kernel integrity\\n");
    Status = EFI_COMPROMISED_DATA; ShadowLine = __LINE__; goto Fail;
  }}
  Status = ParseKernel (Image, ImageSize, &Kernel);''')
    src=one(src,'      (Request->Ramdisk != NULL)) { Status = EFI_UNSUPPORTED;',
            f'''      (!KeepPacked || Request->Ramdisk == NULL || Request->RamdiskSize != {seed} ||
       RamdiskExpandedSize != {data.GIB<<30}ULL || RamdiskOffset != {10448+shift} ||
       ExcludedOffset != 9180 || AsciiStrCmp(CommandLine, "{ARGS}") != 0)) {{ Status = EFI_UNSUPPORTED;''')
    src=one(src,'TreeSize != 11592',f'TreeSize != {files[TREE].stat().st_size}')
    src=one(src,'TrustCacheOffset != 10344',f'TrustCacheOffset != {10344+shift}')
    src=one(src,'      Addon != NULL || Policies != NULL) {', f'''      Addon != NULL || Policies == NULL || PolicyOffset != {10396+shift} || PolicySize != 1712 ||
      !hash_ok((CONST UINT8 *)Tree,(unsigned)TreeSize,TreeHash) ||
      !hash_ok((CONST UINT8 *)Policies,1712,PolicyHash) ||
      !hash_ok((CONST UINT8 *)TrustCaches,451480,TrustHash) ||
      !hash_ok((CONST UINT8 *)Request->Ramdisk,{seed},DataHash)) {{''')
    src=one(src,'  Status = ReadBootVideo (Video, &ShadowGop);',r'''  if (!d91_entropy((UINT8 *)Tree+408)) {
    Print(L"SYS91 STOP: no boot entropy\n");
    Status = EFI_DEVICE_ERROR; ShadowLine = __LINE__; goto Fail;
  }
  Status = ReadBootVideo (Video, &ShadowGop);''')
    src=one(src,'Used != 143179776 || HeadSize != 243843072',
            f'Used != {g["used"]} || HeadSize != {g["head"]}')
    src=one(src,'TrustCacheAddress != TreeAddress + 12288',
            f'''RamdiskAddress != TreeAddress + 12288 || RamdiskBytes != {(seed+4095)&-4096} ||
      TrustCacheAddress != RamdiskAddress + RamdiskBytes || PolicyAddress != Address + Used - 16384''')
    src=one(src,'Copied != 137084928',f'Copied != {g["copied"]}')
    src=one(src,'  FreePool (Image); Image = NULL;',f'''  if (!hash_ok((UINT8 *)(UINTN)PolicyAddress,1712,PolicyHash) ||
      !hash_ok((UINT8 *)(UINTN)TrustCacheAddress,451480,TrustHash) ||
      !hash_ok((UINT8 *)(UINTN)RamdiskAddress,{seed},DataHash)) {{
    Status = EFI_COMPROMISED_DATA; ShadowLine = __LINE__; goto Fail;
  }}
  FreePool (Image); Image = NULL;''')
    src=one(src,'SSD09 26C91 XNU NVMe 4 KiB: terminal diagnostic, not a system boot',
            'SYS91: macOS 27.3.1 26C91 / NVMe root / persistent Data')
    src=kernel.substitute(src,'  if (!Print (L"XNU ENTRY: M within 30s', '  for (Attempt = 0; Attempt < 3; Attempt++)',
                          '  Print (L"SYS91: loading XNU from the verified boot set.\\n");\n')
    return handoff_checks(src,g,'SYS91')


def handoff_checks(src,g,tag):
    pages=','.join(hex(k) for k in g['code_pages'])
    src=kernel.substitute(src,'    // Check the actual entry and first-CPU code pages',
                          '    CONST struct marker_request Live =',f'''    // Attribute protocol reads two pages at a time. The complete kernel
    // and payloads have already been checked, including the trust cache.
    STATIC CONST UINT32 ExecPages[] = {{{pages}}};
    if (!Unprotected(HeadAttrs) ||
        U32((VOID *)(UINTN)(Address + {g["entry"]:#x})) != {g["entry_word"]:#x} ||
        CompareMem((VOID *)(UINTN)(Address + {g["first"]:#x}),FirstCpuCode,sizeof(FirstCpuCode)) != 0) {{
      Status = EFI_COMPROMISED_DATA; ShadowLine = __LINE__; goto Fail;
    }}
    for (UINTN I=0; I<sizeof(ExecPages)/sizeof(ExecPages[0]); I++) {{
      if (!Unprotected(denali_head_query(gBS,Address+ExecPages[I],8192))) {{
        Status = EFI_COMPROMISED_DATA; ShadowLine = __LINE__; goto Fail;
      }}
    }}
    for (UINTN I=0; I<16; I+=2) {{
      struct denali_head_attrs Pair=denali_head_query(gBS,Address+{g["pool"]:#x}+I*4096,8192);
      if (Pair.locate!=EFI_SUCCESS || Pair.status[0]!=EFI_SUCCESS || Pair.status[1]!=EFI_SUCCESS ||
          ((Pair.attrs[0]|Pair.attrs[1])&(EFI_MEMORY_RP|EFI_MEMORY_RO))) {{
        Status = EFI_COMPROMISED_DATA; ShadowLine = __LINE__; goto Fail;
      }}
    }}
''')
    src=src.replace('SSD09 STOP',tag+' STOP')
    for old,new,count in ((base.END,g['end'],2),(base.ENTRY,g['entry'],2),(base.ARENA,g['arena'],1)):
        if old!=new:
            require(src.count(hex(old))==count,'old geometry not unique')
            src=src.replace(hex(old),hex(new))
    require(g['entry_word']==0x140006f5 and src.count('FirstCpuCode')==3 and 'DNA4C75E' not in src and
            ('MarkerConfirmed' in src)==(tag=='Y91') and 'ssd09_pages(io,arena)' in src,'loader guard drift')
    return src


def marker(g):
    path=TEMPLATE/'denali_marker_gate.c'
    require(sha(path)=='0069f37f20addf182498f80ac06dbc1a247b459646749a6fc22a03691e2a5348','gate changed')
    src=path.read_text()
    for old,new in ((base.END,g['end']),(base.HEAD,g['head']),(base.ENTRY,g['entry'])):
        if old!=new:
            src=one(src,hex(old),hex(new))
    src=kernel.substitute(src,'/* Restricted to one fixed terminal probe', '#include "denali_marker_gate.h"',
            '/* Denali disk boot. Only the pinned head is claimed before EBS. */\n')
    return one(src,'    status = r->leave(r->image, key);','''    // Recompute exclusions from the *same* map/key passed to EBS, also
    // after EFI_INVALID_PARAMETER. No allocation or firmware call until leave.
    const UINT64 raw=(UINT64)(UINTN)r->map, mask=4095;
    if (raw>MAX_UINT64-mask-r->capacity || (UINT64)(UINTN)r->args!=r->args_pa)
        return attempt ? MARKER_PARK : MARKER_REFUSE;
    const struct denali_range keep={raw & ~mask,((raw+r->capacity+mask)&~mask)-(raw&~mask)};
    UINT8 *excluded=(UINT8 *)(UINTN)(r->args_pa+4096+9180);
    if (!denali_boot_window_publish(r->map,size,stride,version,HEAD,&r->gop,&keep,1,
                                    NULL,0,excluded,16*DENALI_EXCLUSIONS,
                                    (DARWIN_BOOT_ARGS *)(UINTN)r->args_pa))
        return attempt ? MARKER_PARK : MARKER_REFUSE;
    status = r->leave(r->image, key);''')


def link(dest,src,g,code,driver=DRIVER):
    old=gate.old
    shadow=old.driver.shadow
    _,make,flags,includes=shadow.build_inputs()
    entry=shadow.MODULE/'OUTPUT/Entry.obj'
    armsha=install.digest_engine(dest)
    require(sha(entry)==old.driver.marker_live.ENTRY,'other ARM64 entry')
    path=dest/'DarwinBoot.c'
    local=dest/gate.GATE.name
    dispatch=dest/gate.DISPATCH.name
    path.write_text(src)
    local.write_text(marker(g))
    require(sha(TEMPLATE/dispatch.name)=='63e5feda6e621bf34356cc3be437159217ce53aa603c47b15c511addc5899299','other dispatch')
    shutil.copyfile(TEMPLATE/dispatch.name,dispatch)
    pe=dest/'Sys91.dll'
    raw,symbols,_=shadow.link_driver(pe,path,make,flags,includes,
        ['-DDENALI_FIELD_HEAD=1','-DDENALI_FIELD_TAIL=1','-DDENALI_FIRST_CPU_ONLY=1'],
        [local,dispatch],[entry,armsha])
    require(code in raw and all(k in symbols for k in ('denali_marker_gate','denali_marker_dispatch',
             'd91_armsha','DarwinEnter')),'handoff missing')
    old.gic.convert(old.GENFW,pe,dest/driver)
    require(code in (dest/driver).read_bytes(),'conversion dropped first CPU check')
    return dest/driver


def entry():
    return f'''[[entry]]
id = "system-91"
title = "{TITLE}"
type = "xnu"
path = "Payloads/{STEM}"
initrd = "Payloads/{SEED}"
args = "{ARGS}"
'''


def internal():
    return f'''version = 1
[boot]
timeout = 3
default = "system-91"
[kits]
autoload = false
[[driver]]
path = "Payloads/{DRIVER}"
'''+entry()


def assemble():
    dest=Path(tempfile.mkdtemp(dir=WORK,prefix='system-'))
    print('System boot',dest.name,flush=True)
    files,v=boot_files()
    g,code=geometry(files[STEM],v)
    tree_bytes,shift=tree()
    files[TREE]=dest/TREE
    files[TREE].write_bytes(tree_bytes)
    files[DRIVER]=link(dest,source(files,g,code,shift),g,code)
    final=(dest/DRIVER).read_bytes()
    require(all(bytes.fromhex(sha(p)) in final for k,p in files.items() if k!=DRIVER),'EFI pin missing')
    config=dest/'unixnu.toml'
    config.write_text(internal())
    require(tomllib.loads(config.read_text())['entry'][0]['initrd']=='Payloads/'+SEED,'Data disk not selected')
    print('ARM64 disk driver',sha(files[DRIVER]),flush=True)
    manifest=esp.assemble(dest,{esp.CFG:config}|{esp.PAYLOAD+k:p for k,p in files.items()})
    print('ESP',manifest['bytes'],manifest['sha256'],flush=True)
    # Building a boot driver must never package the superseded raw installer.
    record={'geometry':g,'files':{k:sha(p) for k,p in files.items()},'input':v['sha256'],
            'disk_menu':sha(config),'kernel_sha256':v['native_sha256'],
            'source':sha(dest/'DarwinBoot.c'),'esp':sha(dest/'esp.json')}
    (dest/'bundle.json').write_text(json.dumps(record,indent=2)+'\n')
    return dest


if __name__=='__main__':
    os.umask(0o077)
    assemble()
