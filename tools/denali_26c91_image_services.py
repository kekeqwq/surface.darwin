"""Z13: retain both original Image4 personalities on /defaults and observe service startup.

Never read the query value or change the client's return path. Trace only
IOKit lifecycle events, known service categories and aggregate block counts.
"""
import mmap
import os
import sys

import denali_26c91_media_identity as media
from denali_26c91_accelerator import INITIAL, EXTRA, PROFILE, abi, loader, members, one, require, rk
from denali_26c91_timesync import providers
from sources import check


def services(src):
    point = '\nbool\nIOService::startCandidate( IOService * service )'
    src = one(src,point,'''
extern "C" {
    unsigned denali_image_stage[2], denali_image_wait[2], denali_image_blocks[2], denali_aes_wait;
    thread_t denali_image_threads[2];
}
static inline void denali_image_match(int index, unsigned phase, unsigned label)
{
    if (index>=0) __atomic_store_n(&denali_image_wait[index],(phase<<24)|label,__ATOMIC_RELEASE);
    if (label==25) __atomic_store_n(&denali_aes_wait,phase,__ATOMIC_RELEASE);
}
'''+point)
    pos = '\tok = service->start(this);'
    src = one(src,pos,'''
    int denali_index=-1;
    if (!strcmp(getName(),"defaults")) {
        const char *cls=service->getMetaClass()->getClassName();
        if (!strcmp(cls,"AppleImage4")) denali_index=0;
        if (!strcmp(cls,"Image4")) denali_index=1;
    }
    if (denali_index>=0) {
        __atomic_store_n(&denali_image_threads[denali_index],current_thread(),__ATOMIC_RELEASE);
        __atomic_store_n(&denali_image_stage[denali_index],1U,__ATOMIC_RELEASE);
    }
'''+pos+'''
    if (denali_index>=0) {
        __atomic_store_n(&denali_image_stage[denali_index],ok?2U:3U,__ATOMIC_RELEASE);
        __atomic_store_n(&denali_image_threads[denali_index],(thread_t)nullptr,__ATOMIC_RELEASE);
    }''')
    pos = '    if (denali_check) {\n        static const char *const names[] = {'
    src = one(src,pos,'''    int denali_who=-1;
    for (int i=0;i<2;i++)
        if (__atomic_load_n(&denali_image_threads[i],__ATOMIC_ACQUIRE)==current_thread()) denali_who=i;
    unsigned code=0;
    {
        static const char *const names[] = {''')
    src = one(src,'        unsigned code=0;\n        OSString *tag=','        OSString *tag=')
    src = one(src,'        denali_query_match(1,code);','''        if (denali_check) denali_query_match(1,code);
        denali_image_match(denali_who,1,code);''')
    for prefix,expr in [('        ','timeout==UINT64_MAX?3:2'),('    ','result?4:5')]:
        pos = prefix+'if (denali_check) denali_query_match('+expr+',0);'
        src = one(src,pos,pos+'\n'+prefix+'denali_image_match(denali_who,'+expr+',code);')
    return src


def sources(end):
    out = media.sources(end)
    out['IOService.cpp'] = services(out['IOService.cpp'])
    pos = '    extern thread_t denali_query_owner;'
    out['sched_prim.c'] = one(out['sched_prim.c'],pos,pos+'''
    extern thread_t denali_image_threads[2];
    extern unsigned denali_image_blocks[2];
    for (int i=0;i<2;i++)
        if (self && __atomic_load_n(&denali_image_threads[i],__ATOMIC_ACQUIRE)==self)
            __atomic_fetch_add(&denali_image_blocks[i],1U,__ATOMIC_RELAXED);''')
    cpu = one(out['ArmCpu.cpp'],'bytes=17*width*4*rows;', 'bytes=19*width*4*rows;')
    pos = '    extern volatile int sheng_software_aes_state;'
    cpu = one(cpu,pos,pos+'''
    extern volatile uint32_t armdt_platform_defaults_count;
    extern unsigned denali_image_stage[2], denali_image_wait[2], denali_image_blocks[2], denali_aes_wait;''')
    pos = '    render(base+16*width*4*rows,disk,false);'
    out['ArmCpu.cpp'] = one(cpu,pos,pos+'''
    char pair[80]=" DEFAULTS          APPLE4            IMAGE4            AES WAIT";
    hex(pair+10,armdt_platform_defaults_count);
    hex(pair+28,__atomic_load_n(&denali_image_stage[0],__ATOMIC_ACQUIRE));
    hex(pair+46,__atomic_load_n(&denali_image_stage[1],__ATOMIC_ACQUIRE));
    hex(pair+64,__atomic_load_n(&denali_aes_wait,__ATOMIC_ACQUIRE));
    render(base+17*width*4*rows,pair,false);
    char waits[80]=" A WAIT            A BLOCK           I WAIT            I BLOCK";
    hex(waits+10,__atomic_load_n(&denali_image_wait[0],__ATOMIC_ACQUIRE));
    hex(waits+28,__atomic_load_n(&denali_image_blocks[0],__ATOMIC_RELAXED));
    hex(waits+46,__atomic_load_n(&denali_image_wait[1],__ATOMIC_ACQUIRE));
    hex(waits+64,__atomic_load_n(&denali_image_blocks[1],__ATOMIC_RELAXED));
    render(base+18*width*4*rows,waits,false);''')
    return out


def verify(work, *, generate=sources):
    report = media.verify(work,generate=generate)
    sys.path.insert(0,str(check('XnuPrelink')))
    from kc_image import Image

    def entries(path):
        with path.open('rb') as f, abi.Reader(f.fileno(),0,access=mmap.ACCESS_READ) as raw:
            return providers(Image(raw))

    original = entries(abi.BOARD)
    final = entries(work/(PROFILE+'-fileset')/'kernel.macho')
    for name in ('Image4','AppleImage4'):
        bundle = 'com.apple.security.'+name
        require(final[bundle]==original[bundle] and final[bundle][name]['IONameMatch']=='defaults' and
                final[bundle][name]['IOProviderClass']=='IOPlatformDevice' and
                final[bundle][name]['IOClass']==name, 'different Image4 provider')
    return report


if __name__=='__main__':
    os.umask(0o077)
    require(sys.argv[1:]==['--build'],'only build Z13')
    import denali_26c91_image_services as driver
    work = rk.build(INITIAL,generate=driver.sources,extra_units=EXTRA,tag='z13',storage_inputs=members,
                    denali_gop=True,denali_cover=True,denali_aes=True,image4_pair=True)
    loader.package(work,driver.sources,'Z13')
