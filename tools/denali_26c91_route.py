"""Z10. Resolve PID 1's registered sysctl path and distinguish waits from data transfer."""
import os
from pathlib import Path
import sys

import denali_26c91_sysctl as query
from denali_26c91_sysctl import INITIAL, PROFILE, loader, members, one, require, rk
from denali_26c91_mount import IO, XNU, sha

OSFMK = IO.parents[1]/'osfmk/DEVELOPMENT'
EXTRA = query.EXTRA + (('IOService', 'IOService.cpp', IO), ('sched_prim', 'sched_prim.c', OSFMK))
# Only these public class/resource tags can appear as a nonzero index.
CLASSES = ('IOPlatformExpertDevice', 'IOPlatformExpert', 'IOResources', 'IOMedia',
           'IOBlockStorageDevice', 'IOMediaBSDClient', 'AppleAPFSContainer',
           'AppleAPFSVolume', 'AppleKeyStore', 'IOTimeSyncClockManager',
           'IOFramebuffer', 'IOSurfaceRoot', 'AppleSMC', 'IOHIDSystem',
           'IORootParent', 'IOPMrootDomain', 'IONVRAM', 'IOService', 'AppleARMPE',
           'IOPlatformUUID', 'boot-uuid-media', 'BSD', 'IOBSD', 'IOCryptoAccelerator')


def waits(out):
    for src, obj, hashes in (
        (XNU/'iokit/Kernel/IOService.cpp', IO/'IOService.cpo', (
            'eb88d26393116579f86932497fe99961db55ed095a5e33457d9c166392bc9154',
            'ccc05355bc99a9a7a04039af98dc069953d77c46d97a22f363261fb6efacbb0b',
            '5c1733ed565f754a91084591b05f537712b662b04655568867a0da18d05b89a2')),
        (XNU/'osfmk/kern/sched_prim.c', OSFMK/'sched_prim.o', (
            'f994d2df5064bdd62a4df48c3c4a6890ea60da0ff9672c1cefe87ee293a11fc9',
            '77e9376e94de67cde57ec93546da9c99057a6742c807675b30b0b814a39404f7',
            '3eb19ddd05a57d167d7d22c9ff8a6fbfd81a2bc81ce4177eb630a2596845caef'))):
        require((sha(src), sha(obj), sha(obj.with_name(obj.name+'.json'))) == hashes, 'wait input changed')
        out[src.name] = src.read_text()

    # The scheduler observes an in-flight synchronous call. No locks, logging,
    # dereference of a stored thread or modification of the wait itself.
    s = out['sched_prim.c']
    i = s.index('\nthread_block_reason(\n')
    j = s.index('\nwait_result_t\nthread_block(\n', i)
    block = s[i:j]
    pos = '\ts = splsched();'
    block = one(block, pos, pos+'''
    extern thread_t denali_query_owner;
    extern void denali_query_block(unsigned, unsigned);
    const bool denali_observe = self && __atomic_load_n(&denali_query_owner,__ATOMIC_ACQUIRE)==self;
    if (denali_observe) denali_query_block(1,(unsigned)self->block_hint);''')
    pos = '\tsplx(s);'
    out['sched_prim.c'] = s[:i]+one(block, pos, '    if (denali_observe) denali_query_block(2,0);\n'+pos)+s[j:]

    s = out['IOService.cpp']
    i = s.index('\nIOService *\nIOService::waitForMatchingServiceWithToken(')
    j = s.index('\nIOService *\nIOService::waitForMatchingService(', i)
    block = s[i:j]
    pos = '\tLOCKWRITENOTIFY();'
    block = one(block, pos, '''
    const bool denali_check = __atomic_load_n(&denali_query_owner,__ATOMIC_ACQUIRE)==current_thread();
    if (denali_check) {
        static const char *const names[] = {'''+','.join('"'+v+'"' for v in CLASSES)+'''};
        unsigned code=0;
        OSString *tag=OSDynamicCast(OSString,matching->getObject(gIOResourceMatchKey));
        if (!tag) tag=OSDynamicCast(OSString,matching->getObject(gIOProviderClassKey));
        if (tag) {
            for (unsigned n=0;n<sizeof(names)/sizeof(names[0]);n++)
                if (tag->isEqualTo(names[n])) { code=n+1; break; }
        }
        denali_query_match(1,code);
    }
'''+pos)
    pos = '\t\tif (UINT64_MAX != timeout) {'
    block = one(block, pos, '        if (denali_check) denali_query_match(timeout==UINT64_MAX?3:2,0);\n'+pos)
    pos = '\tUNLOCKNOTIFY();'
    block = one(block, pos, pos+'\n    if (denali_check) denali_query_match(result?4:5,0);')
    out['IOService.cpp'] = s[:i]+'''
extern "C" thread_t denali_query_owner;
extern "C" void denali_query_match(unsigned,unsigned);
'''+block+s[j:]


def route(s):
    # Only the kernel-built canonical path for a numeric request. Capture
    # before XNU appends MIB arguments, never the user-supplied name or data.
    pos = 'found:\n\n\t/*\n\t * indx is the index of the first remaining OID name,'
    s = one(s, pos, '''found:
    if (denali_trace && namestring_started) {
        extern void denali_registered_path(const char *);
        denali_registered_path(namestring);
    }

\t/*
\t * indx is the index of the first remaining OID name,''')
    pos = 'sysctl_old_user(struct sysctl_req *req, const void *p, size_t l)\n{'
    s = one(s, pos, pos+'''
    extern void denali_query_transfer(unsigned);
    denali_query_transfer(1);''')
    pos = '\t\t\terror = copyout((const void*)p, (req->oldptr + req->oldidx), i);'
    s = one(s, pos, '            denali_query_transfer(2);\n'+pos+'''
            denali_query_transfer(error ? 4 : 3);''')
    return s


def sources(end):
    out = query.sources(end)
    waits(out)
    out['kern_newsysctl.c'] = route(out['kern_newsysctl.c'])
    cpu = one(out['ArmCpu.cpp'], 'bytes=13*width*4*rows;', 'bytes=15*width*4*rows;')
    pos = "    if (c>='0' && c<='9') return font[c-'0'][y];"
    cpu = one(cpu, pos, '''    if (c=='.') return y==6?4:0;
    if (c=='_') return y==6?31:0;
    if (c=='-') return y==3?14:0;
'''+pos)
    pos = '    void denali_query_event(unsigned,unsigned);'
    cpu = one(cpu, pos, '''
    static char registered_path[70];
    static unsigned transfer_state, match_state, block_state, block_count;
    extern thread_t denali_query_owner;
    thread_t denali_query_owner;
    void denali_registered_path(const char *);
    void denali_query_transfer(unsigned);
    void denali_query_block(unsigned,unsigned);
    void denali_query_match(unsigned,unsigned);
    void denali_registered_path(const char *p) {
        if (!denali_launch_active()) return;
        for (unsigned i=0;i<sizeof(registered_path);i++) {
            char c=p?*p:0;
            if (c) ++p;
            else p=nullptr;
            if (c>='a' && c<='z') c=(char)(c-'a'+'A');
            if (c && !(c>='A' && c<='Z') && !(c>='0' && c<='9') && c!='_' && c!='.') c='-';
            __atomic_store_n(&registered_path[i],c,__ATOMIC_RELAXED);
        }
    }
    void denali_query_transfer(unsigned step) {
        if (__atomic_load_n(&denali_query_owner,__ATOMIC_ACQUIRE)==current_thread())
            __atomic_store_n(&transfer_state,step,__ATOMIC_RELAXED);
    }
    void denali_query_block(unsigned step,unsigned hint) {
        if (step==1) __atomic_fetch_add(&block_count,1U,__ATOMIC_RELAXED);
        __atomic_store_n(&block_state,(step<<24)|hint,__ATOMIC_RELAXED);
    }
    void denali_query_match(unsigned step,unsigned label) {
        if (step!=1) label=__atomic_load_n(&match_state,__ATOMIC_RELAXED)&65535U;
        __atomic_store_n(&match_state,(step<<24)|label,__ATOMIC_RELAXED);
    }
'''+pos)
    pos = '    void denali_query_event(unsigned step,unsigned value) {\n        if (!denali_launch_active()) return;'
    cpu = one(cpu, pos, '''    void denali_query_event(unsigned step,unsigned value) {
        if (step==9) __atomic_store_n(&denali_query_owner,(thread_t)nullptr,__ATOMIC_RELEASE);
        if (!denali_launch_active()) return;
        if (step==1) {
            denali_registered_path(nullptr);
            __atomic_store_n(&match_state,0U,__ATOMIC_RELAXED);
            __atomic_store_n(&transfer_state,0U,__ATOMIC_RELAXED);
            __atomic_store_n(&block_state,0U,__ATOMIC_RELAXED);
            __atomic_store_n(&block_count,0U,__ATOMIC_RELAXED);
        }
        if (step==8) __atomic_store_n(&denali_query_owner,current_thread(),__ATOMIC_RELEASE);''')
    pos = '    render(base+12*width*4*rows,q,false);'
    out['ArmCpu.cpp'] = one(cpu, pos, pos+'''
    char path[80]=" PATH";
    for (unsigned i=0;i<sizeof(registered_path);i++)
        path[8+i]=__atomic_load_n(&registered_path[i],__ATOMIC_RELAXED);
    render(base+13*width*4*rows,path,false);
    char state[80]=" COPY              MATCH             BLOCK             BLOCKS";
    hex(state+10,__atomic_load_n(&transfer_state,__ATOMIC_RELAXED));
    hex(state+28,__atomic_load_n(&match_state,__ATOMIC_RELAXED));
    hex(state+46,__atomic_load_n(&block_state,__ATOMIC_RELAXED));
    hex(state+64,__atomic_load_n(&block_count,__ATOMIC_RELAXED));
    render(base+14*width*4*rows,state,false);''')
    return out


def verify(work, *, generate=sources):
    report = query.verify(work, generate=generate)
    folder = work/PROFILE
    inputs = (folder/'link.filelist').read_text().splitlines()
    for name in ('sched_prim.o', 'IOService.cpo'):
        require([p for p in inputs if Path(p).name==name]==[str(folder/name)], 'wrong wait object')
    return report


if __name__=='__main__':
    os.umask(0o077)
    require(sys.argv[1:]==['--build'], 'only build Z10')
    import denali_26c91_route as driver
    work = rk.build(INITIAL, generate=driver.sources, extra_units=EXTRA, tag='z10', storage_inputs=members,
                    denali_gop=True, denali_cover=True)
    loader.package(work, driver.sources, 'Z10')
