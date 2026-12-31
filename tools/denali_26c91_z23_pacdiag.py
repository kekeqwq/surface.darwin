"""Z23: capture the operands of the Z22 kernel PAC failure on the panel.

Z22 (evidence/denali-26c91-z22-live.json) cleared the Z19-Z21 blocker: no pmap
illegal-VA panic, bsd_init() returned (S237 BSD INIT COMPLETE), APFS saw/found
0xFF with COUNT 0x5D, init_stage reached 1. Then the kernel took a kernel-mode
PAC authentication failure:
  FAULT   PC 049885D0   LR 04988664   ESR 72000002
ESR 0x72000002 is EC 0x1C (ESR_EC_PAC_FAIL), IL=1, key field 2 (ASDA). PC
0x049885D0 is `autda x16, x17` at _ipc_kobject_dealloc_port_and_unlock+0xd0,
the inlined ipc_kobject_get_raw(port, type) that authenticates port->ip_kobject
(port+0x50) with discriminator blend(&port->ip_kobject, type ^ 0x5A). The
earlier iol_pointer autda at +0x50 succeeded, so port lock, io_label_lock and
the label pointer are valid and `type` equals the port's io_type. LR 0x04988664
is the stale link register left by the outlined waitq_held() assert call inside
the same function (+0x164), not a caller address.

Z23 keeps every Z22 kernel change and only extends the panic hook: after
denali_abort_line draws the FAULT row, denali_fault_state(state) overwrites
rows 2-6 and 13 with the faulting register operands and a PAC-stripped frame
chain from the saved x29:
  row 2  PORT x0   TYPE x2   IOB port[0]      KOBJ x16 (raw ip_kobject)
  row 3  X17      X8        SCTL SCTLR_EL1   CPSR
  row 4  CALL 7 return addresses (offset from 0xfffffff007004000)
  row 5  KHI x16>>32   IOLP port[8]   X1      STG init_stage
  row 6  SP       FP        X10           X3
  row 13 CALL2 next 7 return addresses
That distinguishes a stored-value mismatch (ip_kobject signed for another type
or overwritten, e.g. by the ip_nsrequest union alias) from a caller or key
problem. Drivers, I/O, policy and boot arguments are unchanged.
"""
import mmap
import os
import subprocess
import sys

import denali_26c91_z22_user39 as previous
from denali_26c91_image_services import one
from denali_26c91_yoga_aes import INITIAL, PROFILE, loader, require, rk, members, sha

ABORT_LINE = '    if (ss_valid) denali_abort_line(state->pc,state->lr,(unsigned)state->esr);'
FAULT_CALL = ('    extern void denali_fault_state(const uint64_t *);\n'
              '    if (ss_valid) { denali_abort_line(state->pc,state->lr,(unsigned)state->esr);\n'
              '        denali_fault_state((const uint64_t *)state); }')
ANCHOR = 'extern "C" void denali_panic_map(uintptr_t pc, unsigned long long va, unsigned long long pmap,'
FAULT_STATE = r'''extern "C" void denali_fault_state(const uint64_t *s);
extern "C" void denali_fault_state(const uint64_t *s) {
    const uintptr_t base=__atomic_load_n(&surface,__ATOMIC_ACQUIRE);
    if (!base || !s) return;
    constexpr uintptr_t origin=0xfffffff007004000ULL;
    const uint64_t x0=s[0], x1=s[1], x2=s[2], x3=s[3];
    const uint64_t x8=s[8], x10=s[10], x16=s[16], x17=s[17];
    const uint64_t fp=s[29], sp=s[31], cpsr=s[33];
    uint64_t sctlr=0;
    __asm__ volatile("mrs %0, sctlr_el1" : "=r"(sctlr));
    unsigned iob=0, iolp=0;
    if (x0>=0xfffffff000000000ULL && x0<0xfffffffd00000000ULL && (x0&7ULL)==0) {
        iob=*(volatile uint32_t *)(uintptr_t)x0;
        iolp=*(volatile uint32_t *)(uintptr_t)(x0+8);
    }
    unsigned calls[14]={0};
    unsigned n=0;
    uintptr_t cur=(uintptr_t)fp;
    for (unsigned depth=0;depth<24 && n<14;depth++) {
        if (cur<0xffffff8000000000ULL || cur>=0xfffffffc00000000ULL || (cur&7ULL)!=0) break;
        const uintptr_t next=*(volatile uintptr_t *)cur;
        const uintptr_t lr=(uintptr_t)__builtin_ptrauth_strip((void *)*(volatile uintptr_t *)(cur+8),0);
        if (lr>=origin && lr<origin+0x9000000UL) calls[n++]=unsigned(lr-origin);
        if (next<=(uintptr_t)cur) break;
        cur=next;
    }
    char r2[80]=" PAC  PORT          TYPE          IOB           KOBJ";
    hex(r2+11,unsigned(x0));
    hex(r2+25,unsigned(x2));
    hex(r2+39,iob);
    hex(r2+53,unsigned(x16));
    render(base+2*width*4*rows,r2,false);
    char r3[80]=" PAC  X17           X8            SCTL          CPSR";
    hex(r3+11,unsigned(x17));
    hex(r3+25,unsigned(x8));
    hex(r3+39,unsigned(sctlr));
    hex(r3+53,unsigned(cpsr));
    render(base+3*width*4*rows,r3,false);
    char r4[80]=" CALL";
    for (unsigned i=0;i<7 && i<n;i++) hex(r4+5+9*i,calls[i]);
    render(base+4*width*4*rows,r4,false);
    char r5[80]=" PAC  KHI           IOLP          X1            STG";
    hex(r5+11,unsigned(x16>>32));
    hex(r5+25,iolp);
    hex(r5+39,unsigned(x1));
    hex(r5+53,__atomic_load_n(&init_stage,__ATOMIC_ACQUIRE));
    render(base+5*width*4*rows,r5,false);
    char r6[80]=" PAC  SP            FP            X10           X3";
    hex(r6+11,unsigned(sp));
    hex(r6+25,unsigned(fp));
    hex(r6+39,unsigned(x10));
    hex(r6+53,unsigned(x3));
    render(base+6*width*4*rows,r6,false);
    char r13[80]=" CALL2";
    for (unsigned i=0;i<7 && i+7<n;i++) hex(r13+6+9*i,calls[i+7]);
    render(base+13*width*4*rows,r13,false);
    ssd09::barrier();
}
'''


def sources(end):
    out = previous.sources(end)
    cpu = out['ArmCpu.cpp']
    require(cpu.count(ANCHOR) == 1, 'missing panic map anchor')
    out['ArmCpu.cpp'] = one(cpu, ANCHOR, FAULT_STATE + ANCHOR)
    out['sleh.c'] = one(out['sleh.c'], ABORT_LINE, FAULT_CALL)
    return out


def verify(work, *, generate=sources):
    report = previous.verify(work, generate=generate)
    d = work/PROFILE
    cpu = (d/'ArmCpu.cpp').read_text()
    sleh = (d/'sleh.c').read_text()
    require(cpu.count('extern "C" void denali_fault_state(const uint64_t *s)') == 2 and
            'extern "C" void denali_fault_state(const uint64_t *s) {\n' in cpu and
            cpu.count('char r2[80]=" PAC  PORT          TYPE          IOB           KOBJ";') == 1 and
            cpu.count('char r3[80]=" PAC  X17           X8            SCTL          CPSR";') == 1 and
            cpu.count('char r5[80]=" PAC  KHI           IOLP          X1            STG";') == 1 and
            cpu.count('char r6[80]=" PAC  SP            FP            X10           X3";') == 1 and
            'hex(r2+11,unsigned(x0));' in cpu and 'hex(r2+25,unsigned(x2));' in cpu and
            'hex(r2+39,iob);' in cpu and 'hex(r2+53,unsigned(x16));' in cpu and
            'hex(r3+11,unsigned(x17));' in cpu and 'hex(r3+39,unsigned(sctlr));' in cpu and
            'mrs %0, sctlr_el1' in cpu and
            'iob=*(volatile uint32_t *)(uintptr_t)x0;' in cpu and
            'iolp=*(volatile uint32_t *)(uintptr_t)(x0+8);' in cpu and
            'hex(r5+11,unsigned(x16>>32));' in cpu and 'hex(r5+25,iolp);' in cpu and
            'hex(r5+53,__atomic_load_n(&init_stage,__ATOMIC_ACQUIRE));' in cpu and
            'hex(r13+6+9*i,calls[i+7]);' in cpu and
            'if (cur<0xffffff8000000000ULL || cur>=0xfffffffc00000000ULL || (cur&7ULL)!=0) break;' in cpu and
            '__builtin_ptrauth_strip((void *)*(volatile uintptr_t *)(cur+8),0)' in cpu and
            sleh.count('denali_fault_state((const uint64_t *)state);') == 1 and
            'if (ss_valid) { denali_abort_line(state->pc,state->lr,(unsigned)state->esr);' in sleh and
            'denali_panic_line(panic_caller, (uintptr_t)panic_format_str, matched, status);' in
            (d/'debug.c').read_text(), 'missing Z23 PAC fault diagnostics')
    syms = set(subprocess.check_output(
        ['xcrun', 'nm', '-gUj', d/'mach.development.bcm2837'], text=True, timeout=30).splitlines())
    require('_denali_fault_state' in syms and '_denali_abort_line' in syms and
            '_denali_panic_map' in syms, 'missing Z23 fault symbols')
    kernel = work/(PROFILE + '-fileset')/'kernel.macho'
    with kernel.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as buf:
        require(buf.find(b' PAC  PORT          TYPE          IOB           KOBJ\0') >= 0 and
                buf.find(b' PAC  X17           X8            SCTL          CPSR\0') >= 0 and
                buf.find(b' PAC  KHI           IOLP          X1            STG\0') >= 0 and
                buf.find(b' PAC  SP            FP            X10           X3\0') >= 0 and
                buf.find((0x8000000000).to_bytes(8, 'little')) >= 0, 'PAC diagnostic rows moved')
    return report


if __name__ == '__main__':
    os.umask(0o077)
    require(sys.argv[1:] == ['--build'], 'only build Z23')
    import denali_26c91_z23_pacdiag as driver
    work = rk.build(INITIAL, generate=driver.sources, extra_units=driver.previous.EXTRA, tag='z23',
                    storage_inputs=members, denali_gop=True, denali_cover=True, denali_aes=True, image4_pair=True)
    loader.package(work, driver.sources, 'Z23')
