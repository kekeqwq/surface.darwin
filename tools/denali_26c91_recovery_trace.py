"""Y93: use XNU's no-kernel-symbols mode and keep unsupported kernel probe providers inactive."""
import os
import sys

from denali_26c91_bsd import recovery, board, one, PROFILE, ROOT, UNITS
import denali_26c91_bsd as bsd
import denali_26c91_recovery_boot as loader
from r0 import sha, require

TRAPS = ROOT/'build/denali-ec0-field-xv5ea7mt'/PROFILE
BSD = board.field.OBJ/'bsd/DEVELOPMENT'
EXTRA = UNITS + (('sleh', 'sleh.c', TRAPS), ('dtrace_subr', 'dtrace_subr.c', BSD))


def tracing():
    kernel = board.field.TREE/'.cache/xnu-work/bsd'
    path = kernel/'dev/dtrace/dtrace_subr.c'
    header = (kernel/'sys/dtrace_impl.h').read_text()
    require(sha(path) == '1469e313ed1732f7cdfee246a3639cef0768637032c47609142099cac96e11c8'
            and sha(BSD/'dtrace_subr.o.json') == '91f382fd0a68998005939fa757a79d90821ee6ba2c3982393e20488025873af1'
            and sha(BSD/'dtrace_subr.o') == '6b954e53970a04d7231c29f7f5bc36576f7509bfe691606a4062289178c86512'
            and '#define DTRACE_KERNEL_SYMBOLS_NEVER 0' in ' '.join(header.split()),
            'DTrace mode definition or source changed')
    src = path.read_text()
    # NEVER is permanent. Block provider attachment as well as module symbol discovery.
    # Keep the original restrictions for every other mode.
    for provider in ('sdt', 'fbt'):
        start = 'dtrace_'+provider+'_probes_restricted(void)\n{'
        src = one(src, start, start+'''
    extern int dtrace_kernel_symbol_mode;
    if (dtrace_kernel_symbol_mode == DTRACE_KERNEL_SYMBOLS_NEVER)
        return TRUE;''')
    return src


def sources(end):
    out = bsd.sources(end)
    out['dtrace_subr.c'] = tracing()
    require(sha(TRAPS/'sleh.c') == '0912554f47be6b185a0eb28e662a72beb44ad9237838e5f084ea7de03af9919b'
            and sha(TRAPS/'sleh.argv.json') == '3ee28692a1886425affad3d56beecd263fe5c5fa3aabff714427aa68f96b8ea4',
            'different exception path')
    capture = '\tos_atomic_cmpxchg(&original_faulting_state, NULL, state, seq_cst);'
    out['sleh.c'] = one((TRAPS/'sleh.c').read_text(), capture, capture+'''
    extern void denali_abort_line(uintptr_t,uintptr_t,unsigned);
    if (ss_valid) denali_abort_line(state->pc,state->lr,(unsigned)state->esr);''')
    place = 'static unsigned panic_drawn;'
    out['ArmCpu.cpp'] = one(out['ArmCpu.cpp'], place, place+'''
extern "C" void denali_abort_line(uintptr_t,uintptr_t,unsigned);
extern "C" void denali_abort_line(uintptr_t pc,uintptr_t lr,unsigned esr) {
    const uintptr_t base=__atomic_load_n(&surface,__ATOMIC_ACQUIRE);
    if (!base || __atomic_exchange_n(&panic_drawn,1U,__ATOMIC_ACQUIRE)) return;
    // Only kernel-relative instruction locations and exception syndrome. No stack or address dump.
    constexpr uintptr_t origin=0xfffffff007004000ULL;
    char text[80]=" FAULT   PC            LR            ESR";
    hex(text+12,pc-origin<0x9000000UL ? unsigned(pc-origin) : 0xffffffffU);
    hex(text+26,lr-origin<0x9000000UL ? unsigned(lr-origin) : 0xffffffffU);
    hex(text+41,esr);
    render(base+width*4*rows,text,true);
    ssd09::barrier();
}''')
    return out


if __name__ == '__main__':
    os.umask(0o077)
    require(sys.argv[1:] == ['--build'] and loader.arguments('Y93').endswith(' dtrace_kernel_symbol_mode=0'),
            'only Y93 with restricted tracing')
    work = recovery.build(142721024, generate=sources, extra_units=EXTRA, tag='y93')
    loader.package(work, sources, 'Y93')
