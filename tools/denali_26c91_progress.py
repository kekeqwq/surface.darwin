"""Bounded user-startup progress samples before the first GOP frame."""
import os
import sys

import denali_26c91_launch as launch
from denali_26c91_launch import EXTRA, loader, members, one, require, rk

INITIAL = launch.INITIAL


def sources(end):
    out = launch.sources(end)
    # Observe synchronous entries from EL0 without saving a single user
    # address, register or argument. Count real SVCs separately from faults.
    anchor = '\tswitch (class) {\n\tcase ESR_EC_SVC_64:'
    out['sleh.c'] = one(out['sleh.c'], anchor, '''    if (is_user) {
        extern void denali_el0_event(unsigned, unsigned);
        denali_el0_event((unsigned)class, class==ESR_EC_SVC_64);
    }
''' + anchor)
    src = one(out['systemcalls.c'], '            denali_user_roles(1);', '''            extern void denali_bsd_enter(unsigned);
            denali_bsd_enter(syscode);
            denali_user_roles(1);''')
    anchor = '\tAUDIT_SYSCALL_EXIT(code, proc, uthread, error);'
    require(src.count(anchor)==2, 'unexpected BSD entry or continuation')
    src = src.replace(anchor, anchor+'''
    if (pid == 1) {
        extern void denali_bsd_result(unsigned, unsigned);
        denali_bsd_result(syscode, (unsigned)error);
    }
''', 1)
    second = '\tproc = current_proc();\n\tuthread = get_bsdthread_info(thread_act);'
    require(src.count(second)==1, 'unexpected syscall continuation')
    mark = src.index(anchor,src.index(second))+len(anchor)
    out['systemcalls.c'] = src[:mark]+'''
    if (proc && proc_pid(proc)==1) {
        extern void denali_bsd_result(unsigned, unsigned);
        denali_bsd_result(code, (unsigned)error);
    }'''+src[mark:]
    cpu = one(out['ArmCpu.cpp'], 'bytes=10*width*4*rows;', 'bytes=12*width*4*rows;')
    cpu = one(cpu, '    case 240:', '''    case 240:
        if ((info>>28)==5) return "USER STARTUP SAMPLE";''')
    cpu = one(cpu, '    void denali_init_stage(unsigned);', '''    void denali_init_stage(unsigned);
    void denali_bsd_enter(unsigned);
    void denali_bsd_result(unsigned,unsigned);
    void denali_el0_event(unsigned,unsigned);
    static unsigned stamp, svc_count, other_count, last_ec, last_bsd, last_err;
    static unsigned region, spawns, spawn_error;
    static unsigned sampler_stopped;
    void denali_el0_event(unsigned ec,unsigned svc) {
        if (__atomic_load_n(&sampler_stopped,__ATOMIC_RELAXED)) return;
        if (svc) __atomic_fetch_add(&svc_count,1U,__ATOMIC_RELAXED);
        else {
            __atomic_fetch_add(&other_count,1U,__ATOMIC_RELAXED);
            __atomic_store_n(&last_ec,ec,__ATOMIC_RELAXED);
        }
    }
    void denali_bsd_enter(unsigned number) {
        __atomic_store_n(&last_bsd,(number<<16)|0xffffU,__ATOMIC_RELAXED);
    }
    void denali_bsd_result(unsigned number,unsigned err) {
        if (!denali_launch_active()) return;
        unsigned pair=(number<<16)|(err&65535U);
        __atomic_store_n(&last_bsd,pair,__ATOMIC_RELAXED);
        if (err) __atomic_store_n(&last_err,pair,__ATOMIC_RELAXED);
        if (number==294 || number==536 || number==550) __atomic_store_n(&region,pair,__ATOMIC_RELAXED);
        if (number==244) {
            if (!err) __atomic_fetch_add(&spawns,1U,__ATOMIC_RELAXED);
            else __atomic_store_n(&spawn_error,err,__ATOMIC_RELAXED);
        }
    }
    void IOSleep(unsigned);
    static void denali_sampler(void *,wait_result_t) {
        const unsigned samples[]={1,3,6,10,15,20,30,45,60,90};
        unsigned previous=0;
        for (unsigned sec : samples) {
            IOSleep((sec-previous)*1000U);
            if (!denali_launch_active()) break;
            previous=sec;
            __atomic_store_n(&stamp,sec,__ATOMIC_RELAXED);
            d91_note(240,0x50000000U|sec);
        }
        __atomic_store_n(&sampler_stopped,1U,__ATOMIC_RELEASE);
        thread_terminate(current_thread());
    }''')
    cpu = one(cpu, '        d91_note(240,n);', '''        d91_note(240,n);
        if (n==5 && denali_launch_active()) {
            thread_t worker=nullptr;
            if (kernel_thread_start(denali_sampler,nullptr,&worker)==KERN_SUCCESS) {
                thread_deallocate(worker);
            } else {
                __atomic_store_n(&sampler_stopped,1U,__ATOMIC_RELEASE);
                __atomic_store_n(&stamp,0xffffffffU,__ATOMIC_RELAXED);
                d91_note(240,0x5fffffffU);
            }
        }''')
    cpu = one(cpu, '    static unsigned exec_stage, user_roles, launch_calls;',
              '    static unsigned exec_stage, user_roles, launch_calls, panic_drawn;')
    cpu = one(cpu, 'static unsigned panic_drawn;', '')
    cpu = one(cpu, '        return !native_legacy_frame_count && !__atomic_load_n(&failure,__ATOMIC_RELAXED) &&',
              '''        return !native_legacy_frame_count && !__atomic_load_n(&failure,__ATOMIC_RELAXED) &&
               !__atomic_load_n(&panic_drawn,__ATOMIC_RELAXED) &&''')
    anchor = '    render(base+9*width*4*rows,user,false);'
    out['ArmCpu.cpp'] = one(cpu, anchor, anchor+'''
    char activity[80]=" SAMPLE            SVC               OTHER EC          PID1 BSD";
    hex(activity+10,__atomic_load_n(&stamp,__ATOMIC_RELAXED));
    hex(activity+28,__atomic_load_n(&svc_count,__ATOMIC_RELAXED));
    hex(activity+46,(__atomic_load_n(&last_ec,__ATOMIC_RELAXED)<<24) |
                      (__atomic_load_n(&other_count,__ATOMIC_RELAXED)&0xffffffU));
    hex(activity+64,__atomic_load_n(&last_bsd,__ATOMIC_RELAXED));
    render(base+10*width*4*rows,activity,false);
    char services[80]=" LAST ERR          REGION            SPAWN             SP ERR";
    hex(services+10,__atomic_load_n(&last_err,__ATOMIC_RELAXED));
    hex(services+28,__atomic_load_n(&region,__ATOMIC_RELAXED));
    hex(services+46,__atomic_load_n(&spawns,__ATOMIC_RELAXED));
    hex(services+64,__atomic_load_n(&spawn_error,__ATOMIC_RELAXED));
    render(base+11*width*4*rows,services,false);''')
    return out


def verify(work, *, generate=sources):
    return launch.verify(work, generate=generate)


if __name__=='__main__':
    os.umask(0o077)
    require(sys.argv[1:]==['--build'], 'only build Z08')
    import denali_26c91_progress as driver
    work = rk.build(INITIAL, generate=driver.sources, extra_units=EXTRA, tag='z08', storage_inputs=members,
                    denali_gop=True, denali_cover=True)
    loader.package(work, driver.sources, 'Z08')
