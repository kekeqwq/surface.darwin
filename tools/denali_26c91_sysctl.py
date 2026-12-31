"""Locate PID 1's early BSD query on the 26C91 Recovery root."""
import os
import sys

import denali_26c91_progress as progress
from denali_26c91_progress import loader, one, members, require, rk
from denali_26c91_launch import BSD, XNU, PROFILE, sha
from denali_26c91_nvme_probe import independent_media

INITIAL = progress.INITIAL
EXTRA = progress.EXTRA + (('kern_newsysctl','kern_newsysctl.c',BSD),)
# Labels are from registered kernel nodes only. Neither user strings nor
# old/new values, thread addresses, trailing MIB arguments or keys are logged.
NODES = ('name2oid','bootargs','bootobjectspath','bootuuid','osrelease','ostype','version',
         'osproductversion','osversion','boot_time','boottime','boot_session_uuid','bootsessionuuid',
         'osvariant_status','sandbox','secure_kernel','hv_vmm_present','dyld_cache_uuid','rosp',
         'machine','model','memsize','cputype','cpusubtype','cpu64bit_capable','pagesize',
         'cachelinesize','logicalcpu','physicalcpu','ncpu','product','target','optional','proc',
         'kern','rootdevice','roots_installed','osreleasetype','kernelslide','shared_region',
         'osbuildconfig','userstack','usrstack64','translated','ptrauth','bootobjects',
         'bootpolicy','apfs','vfs','bootmode','kern.bootargs','name','random','timecounter')


def query():
    source = XNU/'bsd/kern/kern_newsysctl.c'
    require((sha(source),sha(BSD/'kern_newsysctl.o'),sha(BSD/'kern_newsysctl.o.json'))==(
        'fbb78dab54cd2a07a82563522972cca54db268eabcd7f4615713af300c21697e',
        'cbda4abaeeca530d3344a439478259cb88f08bd59d8ee412be6ec8803be24016',
        '8a597a3931cc4431ac6e5ce8d1af7990c5637c662a077235b748ea2a4c287c1f'), 'sysctl input mismatch')
    text = source.read_text()
    start = text.index('\nsysctl_root(boolean_t from_kernel,')
    src = text[start:]
    intro = '\tint error, new_error;\n\tsize_t oldlen = 0, newlen;\n\tint name[CTL_MAXNAME];'
    src = one(src,intro,intro+'''
    extern void denali_query_event(unsigned,unsigned);
    const bool denali_pid1 = proc_pid(p)==1;
    if (denali_pid1) denali_query_event(1,0);''')
    call = '\terror = userland_sysctl(FALSE, namestring, namestringlen, name, uap->namelen, &req, &oldlen);'
    src = one(src,call,'''    if (denali_pid1) denali_query_event(2,0);
'''+call+'''
    if (denali_pid1) denali_query_event(10,(unsigned)error);''')
    anchor = '\tboolean_t namestring_started = FALSE;'
    src = one(src,anchor,anchor+'''
    extern void denali_query_event(unsigned,unsigned);
    const bool denali_trace = !from_kernel && !string_is_canonical && req->p && proc_pid(req->p)==1;
    if (denali_trace) denali_query_event(3,0);''')
    anchor = '\t\tif (oid->oid_number == name[indx]) {'
    src = one(src,anchor,anchor+'''
            if (denali_trace && indx<2)
                denali_query_event(4+indx,(unsigned)oid->oid_number);''')
    anchor = '\toid_handler = oid->oid_handler;'
    src = one(src,anchor,anchor+'''
    if (denali_trace) {
        static const char *const known[] = {''' + ','.join('"'+n+'"' for n in NODES) + '''};
        unsigned label=0;
        if (oid->oid_name) {
            for (unsigned z=0;z<sizeof(known)/sizeof(known[0]);z++)
                if (!strcmp(oid->oid_name,known[z])) { label=z+1; break; }
        }
        denali_query_event(6,(label<<16)|((unsigned)oid->oid_number&0xffffU));
    }''')
    anchor = '\tif (unlocked_node_found) {\n\t\tlck_mtx_lock(&sysctl_unlocked_node_lock);'
    src = one(src,anchor,'    if (denali_trace) denali_query_event(7,0);\n'+anchor)
    anchor = '\t\ti = oid_handler(oid, name + indx, (int)(namelen - indx), req);'
    pos = src.rindex('\tif (',0,src.index(anchor))
    src = src[:pos]+'    if (denali_trace) denali_query_event(8,0);\n'+src[pos:]
    anchor = '\terror = i;\n\n\tif (unlocked_node_found) {'
    return text[:start]+one(src,anchor,'\terror = i;\n    if (denali_trace) denali_query_event(9,(unsigned)i);\n\n\tif (unlocked_node_found) {')


def sources(end):
    out = independent_media(progress.sources(end))
    out['kern_newsysctl.c'] = query()
    cpu = one(out['ArmCpu.cpp'],'bytes=12*width*4*rows;', 'bytes=13*width*4*rows;')
    anchor = '    static unsigned sampler_stopped;'
    cpu = one(cpu,anchor,anchor+'''
    static unsigned query_stage, query_count, query_top, query_second, query_node;
    void denali_query_event(unsigned,unsigned);
    void denali_query_event(unsigned step,unsigned value) {
        if (!denali_launch_active()) return;
        if (step==1) {
            __atomic_fetch_add(&query_count,1U,__ATOMIC_RELAXED);
            __atomic_store_n(&query_top,0U,__ATOMIC_RELAXED);
            __atomic_store_n(&query_second,0U,__ATOMIC_RELAXED);
            __atomic_store_n(&query_node,0U,__ATOMIC_RELAXED);
        }
        if (step==4) __atomic_store_n(&query_top,value,__ATOMIC_RELAXED);
        if (step==5) __atomic_store_n(&query_second,value,__ATOMIC_RELAXED);
        if (step==6) __atomic_store_n(&query_node,value,__ATOMIC_RELAXED);
        __atomic_store_n(&query_stage,(step<<24)|(step>=9 ? value&65535U : 0U),__ATOMIC_RELEASE);
    }''')
    anchor = '    render(base+11*width*4*rows,services,false);'
    out['ArmCpu.cpp'] = one(cpu,anchor,anchor+'''
    char q[80]=" QUERY             MIB               NODE              QUERIES";
    hex(q+10,__atomic_load_n(&query_stage,__ATOMIC_ACQUIRE));
    hex(q+28,(__atomic_load_n(&query_top,__ATOMIC_RELAXED)<<16) |
             (__atomic_load_n(&query_second,__ATOMIC_RELAXED)&65535U));
    hex(q+46,__atomic_load_n(&query_node,__ATOMIC_RELAXED));
    hex(q+64,__atomic_load_n(&query_count,__ATOMIC_RELAXED));
    render(base+12*width*4*rows,q,false);''')
    return out


def verify(work, *, generate=sources):
    report = progress.verify(work, generate=generate)
    folder = work/PROFILE
    require(str(folder/'kern_newsysctl.o') in (folder/'link.filelist').read_text().splitlines(), 'query unit')
    return report


if __name__=='__main__':
    os.umask(0o077)
    require(sys.argv[1:]==['--build'], 'only build Z09')
    import denali_26c91_sysctl as driver
    work = rk.build(INITIAL, generate=driver.sources, extra_units=EXTRA, tag='z09', storage_inputs=members,
                    denali_gop=True, denali_cover=True)
    loader.package(work, driver.sources, 'Z09')
