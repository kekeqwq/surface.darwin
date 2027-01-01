"""Real Denali system volume startup from the Samsung SSD with the measured SSD09 transport."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import zlib

import denali_26c91_native as n
import denali_26c91_native_field as prev
import denali_26c91_target as disk
import denali_match_map as match
import pair_build
from denali_26c91_native import PROFILE, bounds, efi, execute, field, kpi, old, one, release
from r0 import require, sha
from sources import ROOT, check

PACK=disk.pack
STORAGE=field.TREE.parent/'storage-runtime/build/sheng-source-storage'
GLUE=ROOT/'probe/denali_26c91_root.inc'
PLAN_SHA='a039e83416677aa9ab6f9b38af11c5cbd1e53bc07824cee87adcf604bd2a4814'
CPU_SHA='8cc7acb1cbdc20017647cd62c265d209cc0dfa1793c0b1c060fbd1acd6d12030'
BODY_SHA='85303b03a3a810731aa647bf959dbb822ff8791f9fffde98f062925f81412174'
BUNDLE=1712
MIB=1<<20
# Measured from the last 4K block of GPT6. No raw writes to the disk image,
# journal, unused middle, or the final 1024 MiB log reservation.
STORE_CAP=(64<<30)+513*4096


def substitute(src,start,end,after):
    begin=src.index(start)
    stop=src.index(end,begin+len(start))
    return one(src,src[begin:stop],after)


def layout():
    gpt,report=disk.plan()
    info,pieces,sources=PACK.objects()
    require(sha(disk.REPORT)==PLAN_SHA and report==json.loads(disk.REPORT.read_bytes()) and
            report['new_gpt_entries_crc32']=='9a342e49' and not any(gpt['entries'][768:]),'target mismatch')
    raw=sources['LAYOUT.BIN'].read_bytes()
    policy=sources['POLICIES.BIN']
    require(len(raw)==4096 and raw[:8]==b'SHNGROOT' and policy.stat().st_size==BUNDLE and
            sha(policy)==info['vrootb01_sha256'],'unexpected root policy or layout')
    constants=['constexpr unsigned table_crc=0x9a342e49U;',
               f'constexpr unsigned first4k={disk.DATA//8}, end4k={disk.END//8}, rootEnd4k={disk.ROOT_END//8};',
               f'constexpr unsigned limit4k=end4k-262144, store4k=limit4k-{STORE_CAP//4096};',
               'static_assert(rootEnd4k+1024<store4k && end4k*8U<last,"store overlap");',
               'static bool can_write;']
    for name,b in [('expected_id',gpt['primary'][56:72]),('entries',gpt['entries'][:768]),('manifest',raw)]:
        constants.append('static constexpr uint8_t '+name+'[]={'+','.join(map(str,b))+'};')
    lbas=[]
    checks=[]
    for name,volume in zip(('OS00.BIN','SYS00.BIN','APP00.BIN'),PACK.vroot.LABELS,strict=True):
        with sources[name].open('rb') as f:
            head=f.read(4096)
        require(len(head)==4096 and head[32:36]==b'NXSB' and pieces[name]['window']==volume and
                pieces[name]['offset']==0,'not the expected NXSB')
        lbas.append(str(disk.DATA+pieces[name]['root_offset']//512))
        checks.append(f'0x{zlib.crc32(head):08x}U')
    constants+=['static constexpr unsigned image_lba[]={'+','.join(lbas)+'};',
                'static constexpr unsigned image_crc[]={'+','.join(checks)+'};']
    return '\n'.join(constants)+'\n'


def controller():
    require(sha(n.BODY)==BODY_SHA,'unreviewed SSD09 commands')
    body=n.BODY.read_text()
    body=body[body.index('extern "C" {'):]
    body=substitute(body,'constexpr unsigned last=', 'constexpr unsigned cc_on=',
                    'constexpr unsigned last=2000409263U,esp=2048U;\n'+layout())
    body=substitute(body,'static_assert(file>=', 'static_assert(sizeof(denali_ssd_arena)', '')
    body=substitute(body,'static __attribute__((noinline)) bool pattern(', 'struct Ring {', '')
    body=one(body,'        stage=next;', '        if (flags) return;\n        stage=next;')
    body=one(body,'++completed;', '__atomic_fetch_add(&completed,1U,__ATOMIC_RELAXED);')
    body=one(body,'if (((cq[3]>>16)&1)==r.phase || ++cid>65535)',
             'cid=(cid==65535U ? 1U : cid+1);\n        if (((cq[3]>>16)&1)==r.phase)')
    body=substitute(body,'                if (!(flags&1) || page!=4', '\n        }\n        if (page==4',
                    '''                if (!flags || !can_write || page!=4 || (d10&7) || d10<8U*store4k ||
                    d10>=8U*limit4k || (d12!=7 && d12!=0x40000007U) || !valid_pages())
                    return fail(13,d10);
            } else if (opcode || page || d10 || d12 || !flags || !can_write)
                return fail(14,opcode);''')
    body=one(body,'bool header(bool secondary) {','''bool header(bool secondary) {
        for (unsigned i=0;i<sizeof(expected_id);i++)
            if (data()[56+i]!=expected_id[i]) return false;''')
    body=one(body,'get(40,8)>=34 && get(40,8)<=esp','get(40,8)==esp')
    body=one(body,'get(48,8)>=2000408575U && get(48,8)<=last-33','get(48,8)==end4k*8U-1')
    body=substitute(body,'            if (i==0 && (get(0,8)', '            remember(4096);',
                    '''            for (unsigned j=0;j<4096;j++) {
                const unsigned pos=i*4096+j;
                if (data()[j]!=(pos<sizeof(entries) ? entries[pos] : 0U)) return fail(26,pos);
            }
''')
    body=substitute(body,'    bool fat_next(', '    __attribute__((noinline)) bool stop()',
                    '''    __attribute__((noinline)) bool windows() {
        mark(200);
        if (!read(first4k*8,8,true)) return false;
        for (unsigned j=0;j<4096;j++) if (data()[j]!=manifest[j]) return fail(30,j);
        for (unsigned i=0;i<3;i++) {
            mark(201+i);
            if (!read(image_lba[i],8,true)) return false;
            if (get(32,4)!=0x4253584eU || ~crc(~0U,4096,false)!=image_crc[i])
                return fail(31+i,unsigned(get(32,4)));
        }
        return true;
    }
''')
    body=body[:body.index('extern "C" __attribute__((noreturn,noinline)) void denali_ssd_native(')]
    for needle in ('trial_seed','pattern(','0x80080U','exercise(','extent('):
        require(needle not in body,'test command survived')
    return body+(ROOT/'probe/denali_26c91_progress.inc').read_text()+GLUE.read_text()


def cpu(src, transport=None):
    original=check('ArmCpu')/'ArmCpu.cpp'
    require(sha(original)==CPU_SHA,'other processor source')
    ref=original.read_text()
    src=one(src,n.BODY.read_text(),controller() if transport is None else transport)
    src=one(src,'extern "C" __attribute__((noreturn,noinline)) void denali_ssd_observe(void);','')
    src=one(src,'    denali_ssd_native(root,ep,bar,db);','''    denali_ssd_native(root,ep,bar,db);
    nv_root_map=r.view; nv_ep_map=e.view; nv_bar_map=m.view; nv_db_map=doorbell.view;
    d91panel::start();''')
    src=one(src,'struct DenaliPage {','''static OSSharedPtr<IOMemoryMap> nv_root_map, nv_ep_map, nv_bar_map, nv_db_map;
struct DenaliPage {''')
    src=one(src,'bool ArmCpu::prepareGic (void)\n{','''extern "C" __attribute__((noinline)) void denali_ssd_observe(void);
extern "C" void denali_boot_ready(void);
extern "C" void d91_note(unsigned,unsigned);
bool ArmCpu::prepareGic (void)
{''')
    src=one(src,'  if (!mapGic () || !initDistributor () || !wakeRedistributor (true)) { return false; }',
            '''  if (!mapGic ()) denali_match_stop(147);
  denali_startup_mark(146);
  denali_ssd_observe();
  d91_note(204,0);
  if (!initDistributor ()) denali_match_stop(244);
  d91_note(205,0);
  if (!wakeRedistributor (true)) denali_match_stop(245);
  d91_note(206,0);''')
    src=one(src,'''  value = 0;
  __asm__ volatile ("msr icc_bpr1_el1, %0" :: "r" (value) : "memory");''',
            '  // Keep the binary point inherited from the virtual CPU interface.')
    start='bool ArmCpu::start (IOService *provider)'
    end='void ArmCpu::drainPending (void)'
    body=ref[ref.index(start):ref.index(end)]
    body=one(body,'  unsigned skip = 0;','''  denali_startup_mark(143);
  if (!provider) denali_match_stop(147);
  unsigned skip = 0;''')
    body=one(body,'  memcpy (&physical,','''  if (!reg || reg->getLength()<sizeof(physical)) denali_match_stop(147);
  memcpy (&physical,''')
    body=one(body,'  if (secondary) {','''  if (secondary || logicalId || gSelfIpi || gSpiIpi || skipGic) denali_match_stop(147);
  if (secondary) {''')
    body=one(body,'    if ((!skipGic && !prepareGic ()) || !IOCPU::start (provider)) { return false; }',
             '''    if (!prepareGic () || !IOCPU::start (provider)) denali_match_stop(246);
    d91_note(207,physical);''')
    body=one(body,'\n  if (cpuName == nullptr) { return false; }','\n  if (!cpuName) denali_match_stop(246);')
    body=one(body,'  controller = new IOCPUInterruptController;', '''  if (gSmpWanted || gRemoteGic || cpuCount!=1) denali_match_stop(246);
  d91_note(208,cpuCount);
  controller = new IOCPUInterruptController;''')
    for i,site in enumerate(('controller->registerCPUInterruptController ();','controller->enableCPUInterrupt (this);',
                             'gController = controller;', 'armcpu_registered = 1;','registerService ();')):
        body=one(body,'  '+site,'  '+site+f'\n  d91_note({[209,210,211,215,216][i]},0);')
    body=one(body,'  drainPending ();\n  return true;', '  drainPending ();\n  denali_boot_ready();\n  return true;')
    src=substitute(src,start,end,body)
    for code in (244,245,246):
        src=src.replace(f'denali_match_stop({code});',f'{{ d91_note({code},0); denali_match_stop({code}); }}')
    return one(src,'''  enableGic ();
  if (gSpiIpi) { configureBootSpiIpis (gDist); }
  enableCPUTimeBase (true);
  setCPUState (kIOCPUStateRunning);''','''  d91_note(212,0);
  enableGic ();
  d91_note(213,0);
  enableCPUTimeBase (true);
  d91_note(214,0);
  setCPUState (kIOCPUStateRunning);''')


def startup():
    path=n.PRIOR/'startup.c'
    require(sha(path)=='3fab1025a605844f200d67c6c34512db6dd64e176cb0e51815527ed9ee34da22','startup drift')
    boot=one(path.read_text(),match.WAIT,'''	/* Driver matching can finish on either side of this wait. Publish
	 * with release semantics, then signal; re-check after enrollment. */
	if (!__atomic_load_n(&denali_ready, __ATOMIC_ACQUIRE)) denali_startup_mark(148);
	while (!__atomic_load_n(&denali_ready, __ATOMIC_ACQUIRE)) {
		if (assert_wait((event_t)&denali_ready, THREAD_UNINT) == THREAD_WAITING) {
			if (__atomic_load_n(&denali_ready, __ATOMIC_ACQUIRE)) {
				clear_wait(current_thread(), THREAD_AWAKENED);
			} else {
				thread_block(THREAD_CONTINUE_NULL);
			}
		}
	}
	d91_note(217, 0);
	bsd_init();
	d91_note(237, 0);''')
    return one(boot,'void denali_match_stop(unsigned) __attribute__((noreturn));','''static unsigned denali_ready;
extern void d91_note(unsigned, unsigned);
void denali_boot_ready(void);
void denali_boot_ready(void)
{
	__atomic_store_n(&denali_ready, 1U, __ATOMIC_RELEASE);
	thread_wakeup((event_t)&denali_ready);
}
void denali_match_stop(unsigned) __attribute__((noreturn));''')


def bsd():
    path=kpi.OLD/'bsd_init.c'
    require(sha(path)=='0cbf92d9718ca01a2a7c452830498a49e9e4a5ce0392c9f2ea1bcb1721b7403a','bsd drift')
    src=one(path.read_text(),'extern bool denali_vm_mark(const boot_args *, unsigned);',
            'extern void d91_note(unsigned, unsigned);\nextern void native_source_storage_start(void);')
    for before,after in [(11,218),(13,229),(14,230),(15,231),(16,233),(17,234),(18,235),(19,238),(20,236)]:
        src=one(src,f'denali_vm_mark((boot_args *)PE_state.bootArgs, {before});',f'd91_note({after}, 0);')
    src=one(src,'\tvfsinit();','''	d91_note(219, 0);
	vfsinit();
	d91_note(220, 0);
	native_source_storage_start();
	d91_note(225, 0);''')
    src=one(src,'\tbsd_autoconf();','\td91_note(226, 0);\n\tbsd_autoconf();')
    src=one(src,'\t\tsetconf();','\t\td91_note(227, 0);\n\t\tsetconf();\n\t\td91_note(228, (unsigned)rootdev);')
    src=one(src,'\t\tprintf("cannot mount root, errno = %d\\n", err);',
            '\t\td91_note(249, (unsigned)err);\n\t\tprintf("cannot mount root, errno = %d\\n", err);')
    src=one(src,'\t\t\t\tnative_owner_root_checkpoint(autherr, owner, device);',
            '''				native_owner_root_checkpoint(autherr, owner, device);
				d91_note(232, (unsigned)(autherr & 65535) | ((unsigned)readonly << 16) |
				    ((unsigned)owner << 17) | ((unsigned)owner_authorized << 18));''')
    # The platform and installation owner checks are those in the pinned
    # UniXNU source. No substitute for the FS ioctl or its return value.
    require('if (autherr && !owner_authorized)' in src and
            'int autherr = VNOP_IOCTL(rootvnode, FSIOC_KERNEL_ROOTAUTH' in src and
            'readonly && device_vnode && native_verified_block_root_authorized(device)' in src,'root policy drift')
    return src


def sizes(end,seed_bytes=0):
    require(end%16384==0 and prev.END<=end<0x9800000 and 0<=seed_bytes<=384*MIB,'image bounds')
    ramdisk=(seed_bytes+4095)&-4096
    used=end+16384+((ramdisk+451480+16383)&-16384)+16384
    return used,used+96*MIB,used+32*MIB


def sources(end,seed_bytes):
    return board_sources(end,sizes(end,seed_bytes))


def board_sources(end,geometry,transport=None):
    data=n.sources(prev.END)
    used,head,small=geometry
    blocks,pages=divmod(head+16384,2*MIB)
    # Recovery has two L2 spill pages per address space. The caller also
    # checks the exact 1 GiB boundaries for both the physical and virtual bases.
    limit=480 if transport is None else 1478
    require(pages and not pages%4096 and 33<blocks<limit,'bootstrap page coverage')
    src=data['start.s']
    for a,b in [('mov x14, #83',f'mov x14, #{blocks-33}'),('mov x14, #115',f'mov x14, #{blocks-1}'),
                ('cmp x14, #115',f'cmp x14, #{blocks-1}'),('cmp x5, #144',f'cmp x5, #{pages//4096}'),
                ('add x9, x9, #24, lsl #12',f'add x9, x9, #{(end-0x8800000)//4096}, lsl #12'),
                ('mov x11, #0xc000',f'mov x11, #{used&65535:#x}'),
                ('movk x11, #0x888,',f'movk x11, #{used>>16:#x},'),
                ('mov x9, #0xc000',f'mov x9, #{small&65535:#x}'),
                ('movk x9, #0xa88,',f'movk x9, #{small>>16:#x},'),
                ('movk x9, #0xe88,',f'movk x9, #{head>>16:#x},')]:
        if a!=b:
            src=one(src,a,b)
    data['start.s']=src
    init=one(data['arm_init.c'],'!sample && step > 199','!sample && step > 255')
    if end!=prev.END:
        init=one(init,hex(prev.END),hex(end))
        data['denali_ec0_packet.h']=one(data['denali_ec0_packet.h'],hex(prev.END)+'U',hex(end)+'U')
    init=one(init,hex(prev.USED),hex(used))
    # Only touched bootstrap pages must be covered by the narrow tables.
    # The final mappings are constructed by arm_vm_init from the full handed
    # off range and darwinboot-memory-excluded. Never admit the synthetic PA.
    init=one(init,'''	args->memSize = args->memSizeActual = (args->physBase == 0x48004000) ? 0xa88c000 : 0xe88c000;''',
             '''	if (args->physBase != 0x880004000ULL || !args->memSizeActual ||
	    args->memSizeActual > args->memSize) {
		(void)denali_vm_mark(args, 1);
		for (;;) __asm__ volatile("wfe");
	}''')
    data['arm_init.c']=init
    panel=one(data['denali_interval.h'],'step <= 199','step <= 255')
    data['denali_interval.h']=one(panel,'color = step == 198 ?', 'color = step >= 244 ? 0xffff4040U : step >= 200 ?')
    packet=one(data['denali_return.inc'],'step <= 199','step <= 255')
    data['denali_return.inc']=one(packet,'!out || phase != 15 ||','!out || (step<200 && phase != 15) ||')
    data['ArmCpu.cpp']=cpu(data['ArmCpu.cpp'],transport)
    data['startup.c']=startup()
    data['bsd_init.c']=bsd()
    return data


def companion(dest,env,name,source,base,cwd):
    prefix='/private/tmp/denali-xsn4s0os/out/'
    args=json.loads((STORAGE/(name+'.command.json')).read_bytes())
    args=[v.replace(prefix,str(field.TREE.parent)+'/') for v in args]
    for original,new in [(base,source),(STORAGE/(name+'.o'),dest/(name+'.o')),(STORAGE/(name+'.d'),dest/(name+'.d'))]:
        require(args.count(str(original))==1,'unexpected storage compile path: '+str(original))
        args[args.index(str(original))]=str(new)
    args+=['-iquote',str(base.parent),f'-ffile-prefix-map={dest}=/denali/disk']
    execute(dest,name,args,field.OBJ/cwd,env)
    return dest/(name+'.o')


def storage(dest,env):
    key=PACK.vroot.OUT/'OS/trusted-key.bin'
    require(key.stat().st_size==395 and sha(key)==json.loads(PACK.vroot.EVIDENCE.read_bytes())['trusted_public_key_sha256'],
            'wrong public trust anchor')
    path=dest/'RootAnchor.c'
    path.write_text('#include <stdint.h>\nconst uint8_t verified_root_key[395]={'+','.join(map(str,key.read_bytes()))+'};\n')
    anchor=companion(dest,env,'RootAnchor',path,STORAGE/'RootAnchor.c','osfmk/DEVELOPMENT')
    original=STORAGE.parent/'sp11-nvme-storage-sources/SourceStorage.cpp'
    src=one(original.read_text(),'extern "C" void native_source_storage_start(void)',
            'extern "C" void d91_note(unsigned,unsigned);\nextern "C" void native_source_storage_start(void)')
    for line,num in [('const OSSymbol *name = OSSymbol::withCString("IOBlockStorageDevice");',221),
                     ('status = OSKextLoadKextWithIdentifier("com.apple.filesystems.apfs");',222),
                     ('void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);',223),
                     ('storageDriver = native_ufs_source_create();',224),
                     ('start_data_disk(provider);',239)]:
        src=one(src,'    '+line,f'    d91_note({num},0);\n    '+line)
    path=dest/'SourceStorage.cpp'
    path.write_text(src)
    storage=companion(dest,env,'SourceStorage',path,original,'iokit/DEVELOPMENT')
    members=[STORAGE/k for k in (*pair_build.REUSE,'NativeUfs.late.o') if k!='SourceStorage.o']
    return [*members,storage,anchor]


def user_boot(work,dest,env,replacements):
    """Build the existing owner-verified macOS mount and firmlink code with this set's UUIDs."""
    import denali_26c91_data as data
    meta=json.loads(data.REPORT.read_text())
    require(meta==data.inspect(data.DATA) and meta['logical']==data.GIB<<30,'other APFS seed')
    windows=json.loads(PACK.vroot.EVIDENCE.read_text())['volumes']
    uuids={k:windows[v]['volume_uuid'] for k,v in (('ROOT','OS'),('CACHE','SystemOS'),('APP','App'))}
    uuids['DATA']=meta['volume_uuid']
    header=dest/'owner-data-volume.h'
    header.write_text(''.join(f'#define XNU_OWNER_{k}_VOLUME_UUID "{v.upper()}"\n' for k,v in uuids.items()))
    source=kpi.prepare(work)
    path=source/'bsd/kern/kern_exec.c'
    src=one(path.read_text(),'extern bool denali_vm_mark(const boot_args *, unsigned);',
            'extern void d91_note(unsigned,unsigned);')
    src=one(src,'\tdenali_vm_mark((boot_args *)PE_state.bootArgs, 21);','')
    src=one(src,'\tif (err == 0) denali_vm_mark((boot_args *)PE_state.bootArgs, 22);','')
    # Reject a seed-only RAM fallback. Require the exact writable persistent
    # window before any mount request, and force-through for both data and bits.
    import denali_26c91_installer as installer
    _,first,blocks=installer.data_header()
    require(first%8==0 and STORE_CAP==meta['logical']+(blocks+1)*4096 and
            first//8+STORE_CAP//4096==disk.END//8-262144,'different Data window')
    location=src.index('\nnative_owner_macos_data_prepare(proc_t p, user_addr_t scratch)\n')
    src=src[:location]+one(src[location:],
            '\tif (!size || size > UINT64_C(0x10000000000) || (size & 4095)) goto done;', f'''
	extern volatile uint32_t native_data_persist_state, native_data_persist_header, native_data_write_back;
	extern volatile uint32_t native_data_persist_gpt, native_data_persist_gpt_after;
	extern volatile uint64_t native_data_persist_first_lba;
	if (size != (64ULL << 30) || native_data_persist_state != 2 ||
	    native_data_persist_header || native_data_write_back ||
	    native_data_persist_gpt || native_data_persist_gpt_after ||
	    native_data_persist_first_lba != {first//8}ULL) {{
		d91_note(247, (native_data_persist_state << 24) | (native_data_persist_header << 16) |
		    ((native_data_persist_gpt & 255) << 8) | (native_data_persist_gpt_after & 255));
		error = EIO;
		goto done;
	}}''')
    for text,num,info in [('load_init_program enter',240,'0'),('SystemOS mount enter',241,'0'),
                          ('SystemOS mount returned',242,'(unsigned)cache_error'),
                          ('Data mount enter',243,'0'),('Data mount returned',250,'(unsigned)data_error')]:
        site=f'\tboot_progress_stage("{text}");'
        src=one(src,site,site+f'\n\td91_note({num}, {info});')
    src=one(src,'\tif (!error) native_owner_data_stage = 5;\n\tif (!error) {',
            '\tif (!error) native_owner_data_stage = 5;\n\td91_note(251, (unsigned)error);\n\tif (!error) {')
    src=one(src,'\tif (!error) native_owner_macos_app_cryptex(p, scratch);',
                '\tif (!error) native_owner_macos_app_cryptex(p, scratch);\n\td91_note(252, (unsigned)error);')
    for level,which in ((3,'"/sbin/launchd"'),(2,'init_programs[i]')):
        prefix='\t'*level
        site=prefix+f'error = load_init_program_at_path(p, (user_addr_t)scratch_addr, {which}, init_envp);'
        index='0' if level==3 else 'i'
        src=one(src,site,prefix+f'd91_note(253, {index});\n'+site+'\n'+prefix+
                f'd91_note(error ? 254 : 255, (((unsigned)({index})) << 16) | (unsigned)(error & 65535));')
    path.write_text(src)
    unit='kern_exec'
    original=kpi.OLD/'kern_exec.o'
    prior=Path(replacements[str(original)])
    argv=json.loads((prior.parent/'kern_exec.argv.json').read_text())
    require(sha(prior.parent.parent/'interface/bsd/kern/kern_exec.c')==sha(kpi.OLD/'kern_exec.c') or
            'ip_caller_is_xpc_launcher' in src,'missing C91 launch interface')
    argv=[s.replace(str(prior.parent.parent)+'/',str(work)+'/') for s in argv]
    argv[argv.index(str(field.TREE/'build/xnu/owner-data-volume.h'))]=str(header)
    for flag in ('XNU_OWNER_CACHE_MOUNT','XNU_OWNER_CACHE_STARTUP','XNU_OWNER_BOOT_MANIFEST',
                 'XNU_OWNER_DATA_MOUNT','XNU_NATIVE_RAM_BLOCK','XNU_OWNER_UNION_SYSTEMOS'):
        argv[argv.index(flag+'=0')]=flag+'=1'
    require('CONFIG_FIRMLINKS' in argv and 'CONFIG_UNION_MOUNTS' in argv and 'XNU_TARGET_OS_OSX' in argv and
            'XNU_OWNER_CRYPTEX_FILES=0' in argv and argv[2:5]==[str(path),'-o',str(dest/'kern_exec.o')],
            'wrong macOS launch recipe')
    execute(dest,unit,argv,field.OBJ/'bsd/DEVELOPMENT',env)
    replacements[str(original)]=str(dest/'kern_exec.o')
    cwd=field.OBJ/'iokit/DEVELOPMENT'
    orig=cwd/'IOKitBSDInit.cpo'
    record=json.loads(Path(str(orig)+'.json').read_text().strip().removesuffix(','))
    argv=[s.replace('/private/tmp/denali-xsn4s0os/out/tree/',str(field.TREE)+'/') for s in record['arguments']]
    require(argv[1:5]==['-xc++',str(kpi.XNU/'iokit/bsddev/IOKitBSDInit.cpp'),'-o',orig.name] and
            not any(s.startswith('-M') for s in argv),'other boot metadata unit')
    argv[4]=str(dest/orig.name)
    argv[argv.index('XNU_OWNER_BOOT_MANIFEST=0')]='XNU_OWNER_BOOT_MANIFEST=1'
    execute(dest,'IOKitBSDInit',argv,cwd,env)
    replacements[str(orig)]=argv[4]
    for out in (dest/'kern_exec.o',dest/orig.name):
        os.utime(out,(1577836800,)*2)


def compile_native(work,end,seed_bytes):
    return compile_board(work,sources(end,seed_bytes),storage,seed_bytes,owner_store=True)


def compile_board(work,generated,storage_inputs,seed_bytes,*,owner_store,extra_units=(),denali_gop=False):
    require(owner_store or not seed_bytes,'cannot use a persistent seed for recovery')
    (work/'tree').symlink_to(field.TREE,target_is_directory=True)
    dest=work/PROFILE
    dest.mkdir()
    env=dict(field.runtime.environment(),ZERO_AR_DATE='1')
    for name,source in generated.items():
        (dest/name).write_text(source)
    cpu_lib=old.archive(dest,env)
    members=storage_inputs(dest,env)
    library=dest/'libDenaliRoot.a'
    subprocess.run(['xcrun','ar','rcs',library,*members],check=True,env=env,timeout=30)
    (dest/'storage.json').write_text(json.dumps({p.name:sha(p) for p in members},indent=2)+'\n')
    replacements=bounds.launch_objects()
    if 'kern_exec.c' in generated:
        # Recovery may instrument the existing launch interface. Replace
        # exactly its object, keeping the other interface objects intact.
        previous = str(kpi.OLD/'kern_exec.o')
        require(not owner_store and not seed_bytes and previous in replacements and
                (dest/'kern_exec.o').is_file() and dest/'kern_exec.o' not in members,
                'invalid Recovery exec input')
        replacements[previous]=str(dest/'kern_exec.o')
    if seed_bytes:
        user_boot(work,dest,env,replacements)
    for unit,name,base in [('start','start.s',kpi.OLD),('arm_init','arm_init.c',n.PRIOR),
                           ('return','denali_return.inc',n.PRIOR),('startup','startup.c',n.PRIOR),
                           ('bsd_init','bsd_init.c',kpi.OLD), *extra_units]:
        cpp_unit = unit in ('IORegistryEntry', 'IOService')
        obj=unit+('.cpo' if cpp_unit else '.o')
        source_units = {'vfs_syscalls': ('bsd', 'vfs'), 'kpi_vfs': ('bsd', 'vfs'),
                        'systemcalls': ('bsd', 'dev/arm'), 'kern_newsysctl': ('bsd', 'kern'),
                        'dtrace_subr': ('bsd', 'dev/dtrace'), 'log': ('libkern', 'os'),
                        'sched_prim': ('osfmk', 'kern'), 'IOService': ('iokit', 'Kernel'),
                        'IORegistryEntry': ('iokit', 'Kernel'),
                        'pmap': ('osfmk', 'arm/pmap'), 'pmap_data': ('osfmk', 'arm/pmap'),
                        'ipc_kobject': ('osfmk', 'kern'), 'stack': ('osfmk', 'kern'),
                        'kern_exit': ('bsd', 'kern')}
        if unit in source_units:
            area, source_folder = source_units[unit]
            require(base == field.OBJ/area/'DEVELOPMENT', 'wrong object folder')
            rec=json.loads((base/(obj+'.json')).read_text().strip().removesuffix(','))
            args=[s.replace('/private/tmp/denali-xsn4s0os/out/tree/',str(field.TREE)+'/') for s in rec['arguments']]
            original=field.TREE/'.cache/xnu-work'/area/source_folder/name
            language = '-xc++' if cpp_unit else '-xc'
            require(args[1:5]==[language,str(original),'-o',obj] and '-c' in args, 'wrong compile source')
            args[2:5]=[str(dest/name),'-o',str(dest/obj)]
            args+=['-iquote',str(original.parent),'-ffile-prefix-map='+str(work)+'=/denali/26C91']
        else:
            args=json.loads((base/(unit+'.argv.json')).read_bytes())
            require(args[2:5]==[str(base/name),'-o',str(base/obj)], 'unexpected object input')
        if unit=='start':
            args[2:5]=[str(dest/name),'-o',str(dest/obj)]
        else:
            args=[v.replace(str(base)+'/',str(dest)+'/').replace(str(base)+'=',str(dest)+'=') for v in args]
            args+=['-iquote',str(base)]
        if unit=='bsd_init' and denali_gop:
            require(not owner_store and args.count('XNU_NATIVE_LEGACY_DISPLAY=0')==1 and
                    'XNU_SHENG_PMGR=0' in args, 'unexpected display profile')
            args[args.index('XNU_NATIVE_LEGACY_DISPLAY=0')]='XNU_NATIVE_LEGACY_DISPLAY=1'
        if unit=='bsd_init' and owner_store:
            for flag in ('XNU_OWNER_ROOT_AUDIT','XNU_OWNER_ROOT_TRUST'):
                args[args.index(flag+'=0')]=flag+'=1'
        require(args[2:5]==[str(dest/name),'-o',str(dest/obj)], 'bad destination')
        cwd='bsd/DEVELOPMENT' if unit in ('bsd_init','dtrace_subr','vfs_subr') else 'osfmk/DEVELOPMENT'
        execute(dest,unit,args,base if unit in source_units else field.OBJ/cwd,env)
        os.utime(args[4],(1577836800,1577836800))
        replacements[str(base/obj)]=args[4]
    kpi.link(work,replacements,env,archive=cpu_lib,storage=library)
    baseline,now=(efi.layout.segments((d/'mach.development.bcm2837').read_bytes(),0,2)
                  for d in (prev.FOLDER,dest))
    change={k:span-baseline[k][1] for k,(off,span) in now.items() if span!=baseline[k][1]}
    print('Storage growth',change,flush=True)
    return prev.END+sum(x for k,x in change.items() if k not in ('__LINKEDIT','__DWARF'))


def build(end=0x882c000,seed_bytes=None):
    if seed_bytes is None:
        import denali_26c91_data as data
        seed_bytes=data.DATA.stat().st_size
    require(os.geteuid() and shutil.disk_usage(ROOT).free>2<<30,'private build space')
    for attempt in range(4):
        work=Path(tempfile.mkdtemp(prefix='c91-root-',dir=ROOT/'build'))
        print(work.name,hex(end),flush=True)
        compile_native(work,end,seed_bytes)
        # Segment deltas include zero-fill. Use the actual prelinked file size.
        report=release.prelink(work)
        if report['bytes']!=end:
            end=report['bytes']
            continue
        require(report['trust_sha256']==efi.release.TRUST,'other release trust cache')
        for p in (work/'release.json',work/PROFILE/'mach.development.map',efi.layout.fileset(work).with_name('verified.json')):
            print(p.name,sha(p),flush=True)
        return work
    raise RuntimeError('geometry did not converge')


if __name__=='__main__':
    require(len(sys.argv)==1,'fixed owner build')
    os.umask(0o077)
    build()
