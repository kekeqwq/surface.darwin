"""Observe launchd exec and the first user-mode BSD calls in real 26C91 Recovery."""
import json
import os
from pathlib import Path
import sys

import denali_26c91_cover_kernel as cover
from denali_26c91_cover_kernel import PROFILE, loader, one, require, rk, sha
from denali_26c91_disk_kernel import bounds, kpi, execute
from denali_26c91_namespace import XNU, BSD

EXTRA = cover.EXTRA + (('systemcalls', 'systemcalls.c', BSD),)
INITIAL = cover.INITIAL
# A fixed bit set only. No path, arguments, user buffers or arbitrary names
# are copied or displayed. A process-name match is not proof of a working UI.
ROLES = ((4, 'diskarbitrationd'), (8, 'WindowServer'), (16, 'Recovery Springboard'),
         (32, 'Disk Utility'), (64, 'InstallAssistant'), (128, 'loginwindow'))


def interface():
    d = Path(bounds.launch_objects()[str(kpi.OLD/'kern_exec.o')]).parent
    src = d.parent/'interface/bsd/kern/kern_exec.c'
    argv = d/'kern_exec.argv.json'
    require(sha(src)=='41bae6b6534a6c64bd020882ccc0b6ab5eb0f4f0b3e5d03c158d3be2e31cacde' and
            sha(argv)=='7410bd28eee8ddfe45d01b5eb9c80c0a61ff3ecdbc068db165f921a675bb86a2',
            'unexpected exec source or recipe')
    return src, json.loads(argv.read_bytes())


def launch_source():
    src, _ = interface()
    # Use XNU's normal path order and propagate every result unchanged.
    line = '\t\terror = load_init_program_at_path(p, (user_addr_t)scratch_addr, init_programs[i], init_envp);'
    return one(src.read_text(), line, '''        extern void denali_exec_stage(unsigned);
        unsigned attempt = (unsigned)i << 16;
        denali_exec_stage(0x10000000U | attempt);
'''+line+'''
        denali_exec_stage(0x20000000U | attempt | ((unsigned)error & 65535U));''')


def call_source():
    src = XNU/'bsd/dev/arm/systemcalls.c'
    require((sha(src), sha(BSD/'systemcalls.o'), sha(BSD/'systemcalls.o.json')) == (
        '7eb44232e6da37c8e6f5d2317ed5cf1d55d02032410b0ddf7007e4ca7b495df4',
        '5c9e2d1dfdba7d9dfd3a599627a427f5515f4640c05f5602b3da3482240fe773',
        'bbae68192d111223600e89dff57fa7dcbea0047f1211af9b8bf2245d42f88f38'), 'unexpected syscall inputs')
    anchor = '\tpid = proc_pid(proc);'
    names = '\n'.join(f'            if (!strncmp(proc->p_comm, "{name}", sizeof(proc->p_comm)-1)) roles |= {bit}U;'
                      for bit, name in ROLES)
    return one(src.read_text(), anchor, anchor+'''
    {
        extern unsigned denali_launch_active(void);
        extern void denali_user_roles(unsigned);
        if (pid == 1 && denali_launch_active()) {
            denali_user_roles(1);
        } else if (pid > 1 && denali_launch_active()) {
            unsigned roles = 2;
'''+names+'''
            denali_user_roles(roles);
        }
    }''')


def members(dest, env):
    objs = cover.members(dest, env)
    src, argv = interface()
    require(argv[2:5]==[str(src), '-o', str(src.parents[3]/PROFILE/'kern_exec.o')] and
            all(a.endswith('=0') for a in argv if a.startswith('XNU_OWNER_')), 'unexpected exec flags')
    argv = [s.replace(str(src.parents[3]/PROFILE)+'/', str(dest)+'/') for s in argv]
    argv[2] = str(dest/'kern_exec.c')
    argv += ['-iquote', str(src.parent), '-ffile-prefix-map='+str(dest.parent)+'=/denali/26C91']
    execute(dest, 'kern_exec', argv, BSD, env)
    os.utime(dest/'kern_exec.o', (1577836800,1577836800))
    return objs


def sources(end):
    out = cover.sources(end)
    out['kern_exec.c'] = launch_source()
    out['systemcalls.c'] = call_source()
    cpu = one(out['ArmCpu.cpp'], 'bytes=9*width*4*rows;', 'bytes=10*width*4*rows;')
    cpu = one(cpu, '    case 240:\n        switch (info) {', '''    case 240:
        if ((info>>28)==1) return "EXEC ATTEMPT";
        if ((info>>28)==2) return "EXEC RESULT";
        if ((info>>28)==3) return "PID 1 USER CALL";
        if ((info>>28)==4) return "RECOVERY USER CALL";
        switch (info) {''')
    anchor = '    void denali_init_stage(unsigned);'
    cpu = one(cpu, anchor, '''    extern volatile uint32_t native_legacy_frame_count;
    static unsigned exec_stage, user_roles, launch_calls;
    void denali_exec_stage(unsigned);
    unsigned denali_launch_active(void);
    void denali_user_roles(unsigned);
    void denali_exec_stage(unsigned value) {
        __atomic_store_n(&exec_stage,value,__ATOMIC_RELEASE);
        d91_note(240,value);
    }
    unsigned denali_launch_active(void) {
        return !native_legacy_frame_count && !__atomic_load_n(&failure,__ATOMIC_RELAXED) &&
               __atomic_load_n(&init_stage,__ATOMIC_ACQUIRE)>=4;
    }
    void denali_user_roles(unsigned roles) {
        const unsigned prior=__atomic_load_n(&user_roles,__ATOMIC_ACQUIRE);
        if (roles==1) {
            const unsigned seen=__atomic_add_fetch(&launch_calls,1U,__ATOMIC_RELAXED);
            if (seen!=1 && seen!=16 && seen!=128 && seen!=1024 && seen!=8192 && seen!=65536) return;
        } else if (!(roles & ~prior)) return;
        const unsigned all=__atomic_fetch_or(&user_roles,roles,__ATOMIC_ACQ_REL) | roles;
        d91_note(240,(roles==1 ? 0x30000000U : 0x40000000U) | all);
    }
''' + anchor)
    anchor = '    render(base+8*width*4*rows,input,false);'
    cpu = one(cpu, anchor, anchor+'''
    char user[80]=" EXEC              CALLS             ROLES             FRAMES";
    hex(user+10,__atomic_load_n(&exec_stage,__ATOMIC_ACQUIRE));
    hex(user+28,__atomic_load_n(&launch_calls,__ATOMIC_RELAXED));
    hex(user+46,__atomic_load_n(&user_roles,__ATOMIC_ACQUIRE));
    hex(user+64,native_legacy_frame_count);
    render(base+9*width*4*rows,user,false);''')
    out['ArmCpu.cpp'] = cpu
    return out


def verify(work, *, generate=sources):
    report = cover.verify(work, generate=generate)
    folder = work/PROFILE
    inputs = (folder/'link.filelist').read_text().splitlines()
    _, original = interface()
    argv = json.loads((folder/'kern_exec.argv.json').read_bytes())
    require([s for s in argv if s.startswith('XNU_')]==[s for s in original if s.startswith('XNU_')],
            'exec configuration changed')
    for name in ('systemcalls.o', 'kern_exec.o'):
        require([p for p in inputs if Path(p).name==name]==[str(folder/name)], 'wrong launch object')
    return report


if __name__=='__main__':
    os.umask(0o077)
    require(sys.argv[1:]==['--build'], 'only build Z07')
    import denali_26c91_launch as driver
    work = rk.build(INITIAL, generate=driver.sources, extra_units=EXTRA, tag='z07', storage_inputs=members,
                    denali_gop=True, denali_cover=True)
    loader.package(work, driver.sources, 'Z07')
