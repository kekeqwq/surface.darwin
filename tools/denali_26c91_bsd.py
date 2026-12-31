"""Trace the interval seen in IMG_0309/0310. The original BSD calls and their order stay intact."""
import os
import re
import sys

import denali_26c91_recovery_kernel as recovery
from denali_26c91_recovery_kernel import one, PROFILE, ROOT, board
from r0 import require, sha

DEBUG = ROOT/'build/denali-reason-u221wcgl'/PROFILE
UNITS = (('debug', 'debug.c', DEBUG),)
PSEUDO = ('pty', 'ptmx', 'mdev', 'bpf', 'fsevents', 'random', 'dtrace', 'helper',
          'lockstat', 'lockprof', 'sdt', 'systrace', 'fbt', 'profile')
LATE = ('dtrace_postinit', 'loopattach', 'gif_init', 'pfloginit', 'ether_family_init',
        'cfil_init', 'pkt_mnglr_init', 'utun_register_control', 'ipsec_init', 'netsrc_init',
        'nstat_init', 'mptcp_control_register', 'rvi_init', 'if_redirect_init', 'kctl_test_init',
        'net_init_run', 'inittodr')
PHASE = {0: 'BSD AUTOCONFIG', 1: 'CONSOLE', 2: 'PSEUDO DEVICES',
         **{16+i: 'INIT '+n.upper() for i, n in enumerate(PSEUDO)},
         32: 'PUBLISH IOBSD', 33: 'IOBSD RETURNED', 34: 'AUTOCONFIG RETURNED',
         **{48+i: n.upper().replace('_', ' ') for i, n in enumerate(LATE)},
         65: 'CLOCK RETURNED'}


def bsd(src):
    io = (board.field.OBJ/'bsd/DEVELOPMENT/ioconf.c').read_text()
    require(re.findall(r'\{\d+,\s+(\w+init)\}', io) ==
            [n+('init' if n == 'mdev' else '_init') for n in PSEUDO], 'pseudodevice order')
    src = one(src, '\tkminit();', '\td91_note(226, 1);\n\tkminit();\n\td91_note(226, 2);')
    src = one(src, '\t\t\t(*pi->ps_func)(pi->ps_count);',
              '\t\t\td91_note(226, 16U+(unsigned)(pi-pseudo_inits));\n\t\t\t(*pi->ps_func)(pi->ps_count);')
    src = one(src, '\tkern_return_t result = IOKitBSDInit();',
              '\td91_note(226, 32);\n\tkern_return_t result = IOKitBSDInit();\n\td91_note(226, 33);')
    src = one(src, '\tbsd_autoconf();', '\tbsd_autoconf();\n\td91_note(226, 34);')
    for i, name in enumerate(LATE):
        call = '\t'+name+('(0);' if name == 'inittodr' else '();')
        src = one(src, call, '\td91_note(226, '+str(48+i)+');\n'+call)
    return one(src, '\tinittodr(0);', '\tinittodr(0);\n\td91_note(226, 65);')


def panel(src):
    # The second line is for a panic site only. Keep the last successful checkpoint visible.
    sub = '    if (n==226) switch(info) {\n'
    for num, label in PHASE.items():
        require(len(label) <= 23, 'too wide for panel')
        sub += f'    case {num}:return "{label}";\n'
    sub += '    }\n'
    src = one(src, 'static const char *label(unsigned n) {',
              'static const char *label(unsigned n,unsigned info) {\n'+sub.rstrip())
    src = one(src, 'const char *name=label(n);', 'const char *name=label(n,info);')
    src = one(src, 'rows=48, bytes=width*4*rows;', 'rows=48, bytes=2*width*4*rows;')

    # Keep all panic drawing independent of the regular path, including its busy flag.
    loop = src[src.index('        for (unsigned y=0;y<rows;y++) {', src.index('static void draw(')):]
    loop = loop[:loop.index('        ssd09::barrier();')]
    src = one(src, loop, '        render(base,text,bad);\n')
    helper = '''static void render(uintptr_t base,const char *text,bool bad) {
'''+loop+'''}
static unsigned panic_drawn;
extern "C" void denali_panic_line(uintptr_t,uintptr_t);
extern "C" void denali_panic_line(uintptr_t pc,uintptr_t fmt) {
    const uintptr_t base=__atomic_load_n(&surface,__ATOMIC_ACQUIRE);
    if (!base || __atomic_exchange_n(&panic_drawn,1U,__ATOMIC_ACQUIRE)) return;
    // Only offsets inside this kernel collection. Do not dereference strings or arguments.
    constexpr uintptr_t origin=0xfffffff007004000ULL;
    char text[80]=" PANIC   CALL          FORMAT";
    hex(text+14,pc-origin<0x9000000UL ? unsigned(pc-origin) : 0xffffffffU);
    hex(text+30,fmt-origin<0x9000000UL ? unsigned(fmt-origin) : 0xffffffffU);
    render(base+width*4*rows,text,true);
    ssd09::barrier();
}
'''
    return one(src, 'static void draw(unsigned n,unsigned info,unsigned io) {',
               helper+'static void draw(unsigned n,unsigned info,unsigned io) {')


def sources(end):
    src = recovery.sources(end)
    src['bsd_init.c'] = bsd(src['bsd_init.c'])
    src['ArmCpu.cpp'] = panel(src['ArmCpu.cpp'])
    require(sha(DEBUG/'debug.c') == '25794c33d7fe92464749a2d66299bd943f5f15388259a6d3c10ca7e18f033b4f'
            and sha(DEBUG/'debug.argv.json') == '42af1f6a3afc4ec89175072de463f4ceef591d39d3ec3c7405582203e4b8a7c2',
            'debug source changed')
    start = '\t/* For very early panics before XNU serial initialization. */'
    src['debug.c'] = one((DEBUG/'debug.c').read_text(), start,
            '\textern void denali_panic_line(uintptr_t, uintptr_t);\n'
            '\tdenali_panic_line(panic_caller, (uintptr_t)panic_format_str);\n'+start)
    return src


if __name__ == '__main__':
    os.umask(0o077)
    require(sys.argv[1:] == ['--build'], 'use --build')
    import denali_26c91_recovery_boot as loader
    work = recovery.build(142721024, generate=sources, extra_units=UNITS, tag='y92')
    loader.package(work, sources, 'Y92')
