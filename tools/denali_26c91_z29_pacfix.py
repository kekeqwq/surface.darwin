"""Z29: fix the T0SZ 26->25 PAC-signed-NULL invalidation and instrument PAC + user faults.

Z28 live (evidence/denali-26c91-z28-live.json, IMG_0352) root cause chain:
  * launchd did NOT exit (exit magic stayed 0). After 16 sysctl queries and
    access(33) returning ENOENT, a Mach syscall reached
    _mach_syscall -> _ipc_port_copyout_send -> _ipc_object_copyout ->
    _ipc_port_lock_check_aligned+0x54 `autda x16, x17` on the IKOT_HOST_PRIV
    (io_bits 0x219, io_state 2) port's iol_pointer.
  * x16 = 0x007BE440_00000000: with T1SZ_BOOT=26 (38-bit kernel VA), address bits
    [37:0] are zero -> a PAC-signed NULL pointer, salt16 = 0x61BD + 0x219 = 0x63D6
    (confirmed on panel X8 = 0x63D6). ESR = 0x72000002 (EC 0x1C ESR_EC_PAC_FAIL,
    DA key). FPAC panicked in handle_pac_fail -> panic_with_thread_kernel_state.
  * Four failing slots across four subsystems all had low 38 bits = 0 AND bit 38 = 1:
      Z23 iol_pointer = 0x0012C54000000000
      Z24 stack.next  = 0x000BA7C000000000
      Z25 bastion[0]  = 0x004B30C000000000
      Z28 iol_pointer = 0x007BE44000000000
    All four are PAC-signed NULLs carrying a 26-bit PAC in [63:38] (PAC LSB at bit 38).
  * Z25 on-device xpacd(0x004B30C000000000) returned 0x0000004000000000: XPACD cleared
    bits [63:39] and kept bit 38 alone -> at fault time the data-pointer PAC field
    placement used 39-bit address width (25-bit PAC in [63:39]), i.e. T0SZ = 25.
  * Z22's pmap_switch_user_ttb() changes TCR_EL1.T0SZ from 26 to 25 lazily when the
    first user pmap activates, and never restores 26 (even on kernel_pmap). Every
    NULL / low-half DA pointer PACDA-signed BEFORE that switch has a 26-bit PAC in
    [63:38]; afterwards AUTDA expects a 25-bit PAC in [63:39] and treats bit 38 as an
    address bit -> FPAC authentication failure. IA-key code pointers use T1SZ=26
    (unchanged) and keep authenticating, explaining why retab/paciasp never failed
    and why these traps only began after Z22 (Z20/Z21 had no such PAC traps).

Z29 changes (minimal, no new bl cross-module calls, branches stay 291):
  1. pmap.c pmap_init() entry (before vm_protect/zone_create_ext and long before
     ipc_init, host_init, stack cache init, mac policy init): run an on-device pacda
     self-test signing NULL and 0x1234567800000000 with modifier 0xDEADBEEF under
     T0SZ=26 and T0SZ=25 (no memory dereference through TTBR0, pure register pacda),
     then leave TCR_EL1.T0SZ = 25 permanently (tlbi vmalle1; dsb sy; isb) and store
     results into denali_exit_info[96,97,100..104]. This moves Z22's already-permanent
     steady-state TCR_EL1 T0SZ=25 earlier, before ANY data pointer is PAC-signed, so
     every subsequent PACDA and AUTDA agree on the 39-bit data PAC layout.
  2. sleh.c handle_user_abort (in addition to Z28's [64..78] user-abort capture):
     samples APDAKeyLo_EL1 into [88] baseline / [89] latest, sets [91] init flag, and
     counts changes into [92] (key-drift monitor; `extern` array is file-scope from Z28).
  3. ArmCpu.cpp denali_fault_state replaced with once-only guarded Z29 kernel-fault
     panel (exit rows still take priority via denali_exit_rows):
       row 2  X16H / X16L (x16 full64 hi/lo) / PKH / PKL (pacda(NULL, x17) under current TCR, full64 hi/lo)
       row 3  X17H / X17L (modifier full64 hi/lo) / N2H (pacda(NULL,x17) under T0SZ=26 hi32) / MFLG flags:
              bit0 cur_null==x16, bit1 n26_null==x16, bit2 brute salt16 match found,
              bit3 pmap self-test ran ([104] magic), bit4 pacda NULL differs for T0SZ 26 vs 25
              ([100]!=[101]), bits 8..15 = salt16 match count low8,
              bit16 live APDAKeyLo_EL1 == native_pac_keys[4], bit17 zero APDA key changes seen ([92]==0)
       row 4  CALL first 5 PAC-stripped kernel-relative return addresses (as Z28)
       row 5  S16A (first matching salt16 or FFFFFFFF) / S16B (second) / TCRL (live TCR_EL1 low32) /
              TFIX ([97] TCR_EL1 after pmap_init hook)
       row 6  V26H ([100] hi32, pacda(0) under T0SZ=26) / V25H ([101] hi32, under T0SZ=25) /
              AKL (live APDAKeyLo_EL1 low32) / NKL (native_pac_keys[4] low32)
       rows 7-12, 15-18: log_rows unchanged (trajectory, GOP/SAM BUS, EXEC/CALLS, SVC/OTHER EC/PID1 BSD,
              QUERY, AES, SSD, DEFAULTS, A/I WAIT)
       row 13 UAL / UAH (last unhandled user FAR lo/hi, [64]) / UPL / UPH (last user PC lo/hi, [65])
       row 14 UES (last user ESR low32, [66]) / KRC (codes[0] vm_fault result, [67]) /
              UCN (unhandled count, [68]) / UHC (FAR>=256GiB count, [76])

If launchd instead exits, Z28 denali_exit_rows still renders NS/CLO/CHI/CSF, FL/FH/ESR/KRC,
PL/PH/CNT/FLG, ML/MH/MES/MKC, XL/XH/HC/FT, RV/GST/ERP/LEN, UL/UH/UEX/UCD, DESC1.
Z26 Bastion non-trapping patch, Z25 stack self-healing, Z24 soft teardown, Z22 39-bit
user pmap geometry, trustcache and read-only internal Samsung policy all unchanged.
"""
import mmap
import os
import subprocess
import sys

import denali_26c91_z28_userabort as previous
from denali_26c91_image_services import one
from denali_26c91_yoga_aes import INITIAL, PROFILE, loader, require, rk, members, sha

EXIT_MAGIC_C = previous.EXIT_MAGIC_C
EXTRA = tuple(previous.EXTRA)
BASTION_PATCH = previous.BASTION_PATCH

PMAP_ANCHOR = 'void\npmap_init(\n\tvoid)\n{\n'
PMAP_HOOK = r'''void
pmap_init(
	void)
{
	/* Z29: establish T0SZ=25 BEFORE any data pointer is PAC-signed, so PACDA and AUTDA
	 * never disagree on data PAC field width (26-bit PAC under T0SZ=26 vs 25-bit PAC
	 * under T0SZ=25 after Z22's lazy user-pmap switch). Includes a pure-register
	 * pacda self-test proving T0SZ sensitivity on hardware. */
	{
		extern uint64_t denali_exit_info[128];
		uint64_t tcr0=0, tcr1=0, t=0, m=0xDEADBEEFULL;
		uint64_t v26=0, w26=0x1234567800000000ULL, v25=0, w25=0x1234567800000000ULL;
		__asm__ volatile("mrs %0, tcr_el1" : "=r"(tcr0));
		t = (tcr0 & ~0x3FULL) | 26ULL;
		__asm__ volatile("msr tcr_el1, %0; isb" :: "r"(t) : "memory");
		__asm__ volatile("pacda %0, %1" : "+r"(v26) : "r"(m));
		__asm__ volatile("pacda %0, %1" : "+r"(w26) : "r"(m));
		t = (tcr0 & ~0x3FULL) | 25ULL;
		__asm__ volatile("msr tcr_el1, %0; isb" :: "r"(t) : "memory");
		__asm__ volatile("pacda %0, %1" : "+r"(v25) : "r"(m));
		__asm__ volatile("pacda %0, %1" : "+r"(w25) : "r"(m));
		__asm__ volatile("tlbi vmalle1; dsb sy; isb" ::: "memory");
		__asm__ volatile("mrs %0, tcr_el1" : "=r"(tcr1));
		denali_exit_info[96] = tcr0;
		denali_exit_info[97] = tcr1;
		denali_exit_info[100] = v26;
		denali_exit_info[101] = v25;
		denali_exit_info[102] = w26;
		denali_exit_info[103] = w25;
		__atomic_store_n(&denali_exit_info[104], 0x5A29C0DEULL, __ATOMIC_RELEASE);
	}
'''

SLEH_KEY_HOOK = (
    '\t{\n'
    + '\t\tuint64_t z29_kl = 0;\n'
    + '\t\t__asm__ volatile("mrs %0, APDAKeyLo_EL1" : "=r"(z29_kl));\n'
    + '\t\tif (!__atomic_load_n(&denali_exit_info[91], __ATOMIC_RELAXED)) {\n'
    + '\t\t\t__atomic_store_n(&denali_exit_info[88], z29_kl, __ATOMIC_RELAXED);\n'
    + '\t\t\t__atomic_store_n(&denali_exit_info[91], 1ULL, __ATOMIC_RELAXED);\n'
    + '\t\t}\n'
    + '\t\tif (z29_kl != __atomic_load_n(&denali_exit_info[88], __ATOMIC_RELAXED)) {\n'
    + '\t\t\tuint64_t z29_kc = __atomic_load_n(&denali_exit_info[92], __ATOMIC_RELAXED) + 1;\n'
    + '\t\t\t__atomic_store_n(&denali_exit_info[92], z29_kc, __ATOMIC_RELAXED);\n'
    + '\t\t}\n'
    + '\t\t__atomic_store_n(&denali_exit_info[89], z29_kl, __ATOMIC_RELAXED);\n'
    + '\t}\n'
    + previous.SLEH_REC_ANCHOR
)

FAULT_STATE_START = ('extern "C" void denali_fault_state(const uint64_t *s);\n'
                     'extern "C" void denali_fault_state(const uint64_t *s) {')
PANIC_MAP_ANCHOR = 'extern "C" void denali_panic_map('

NEW_FAULT_STATE = r'''extern "C" uint64_t native_pac_keys[11];
extern "C" void denali_fault_state(const uint64_t *s);
extern "C" void denali_fault_state(const uint64_t *s) {
    const uintptr_t base=__atomic_load_n(&surface,__ATOMIC_ACQUIRE);
    if (!base || !s) return;
    static uint32_t z29_fault_drawn=0;
    if (__atomic_exchange_n(&z29_fault_drawn,1U,__ATOMIC_ACQUIRE)) return;
    if (denali_exit_rows(base)) return;
    constexpr uintptr_t origin=0xfffffff007004000ULL;
    const uint64_t x0=s[0], x16=s[16], x17=s[17];
    const uint64_t fp=s[29];
    uint64_t tcr=0, akl=0;
    __asm__ volatile("mrs %0, tcr_el1" : "=r"(tcr));
    __asm__ volatile("mrs %0, APDAKeyLo_EL1" : "=r"(akl));
    uint64_t cur_null=0, n26_null=0;
    {
        uint64_t v=0, m=x17;
        __asm__ volatile("pacda %0, %1" : "+r"(v) : "r"(m));
        cur_null=v;
    }
    {
        const uint64_t saved_tcr=tcr;
        uint64_t v=0, m=x17;
        __asm__ volatile("msr tcr_el1, %0; isb" :: "r"((saved_tcr & ~0x3FULL) | 26ULL) : "memory");
        __asm__ volatile("pacda %0, %1" : "+r"(v) : "r"(m));
        n26_null=v;
        __asm__ volatile("msr tcr_el1, %0; isb" :: "r"(saved_tcr) : "memory");
    }
    const unsigned t1sz=unsigned((tcr>>16)&0x3FULL);
    const uint64_t low_mask=(t1sz>=16 && t1sz<=56) ? ((1ULL<<(64-t1sz))-1ULL) : 0x3FFFFFFFFFULL;
    const uint64_t ptr_part=x16 & low_mask;
    const uint64_t mod_base=x17 & 0x0000FFFFFFFFFFFFULL;
    uint64_t br_first=0xFFFFFFFFULL, br_second=0xFFFFFFFFULL;
    unsigned br_count=0;
    for (unsigned s16=0; s16<65536U; ++s16) {
        const uint64_t m=mod_base | ((uint64_t)s16<<48);
        uint64_t v=ptr_part;
        __asm__ volatile("pacda %0, %1" : "+r"(v) : "r"(m));
        if (v==x16) {
            if (br_first==0xFFFFFFFFULL) br_first=s16;
            else if (br_second==0xFFFFFFFFULL) br_second=s16;
            br_count++;
        }
    }
    unsigned mflg=0;
    if (cur_null==x16) mflg|=1U;
    if (n26_null==x16) mflg|=2U;
    if (br_count) mflg|=4U;
    if (__atomic_load_n(&denali_exit_info[104],__ATOMIC_RELAXED)==0x5A29C0DEULL) mflg|=8U;
    if (__atomic_load_n(&denali_exit_info[100],__ATOMIC_RELAXED)!=
        __atomic_load_n(&denali_exit_info[101],__ATOMIC_RELAXED)) mflg|=0x10U;
    mflg|=(br_count & 0xFFU)<<8;
    if (akl==native_pac_keys[4]) mflg|=0x10000U;
    if (__atomic_load_n(&denali_exit_info[92],__ATOMIC_RELAXED)==0) mflg|=0x20000U;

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
    denali_hex4(base,2,"      X16H          X16L          PKH           PKL",
        unsigned(x16>>32),unsigned(x16),unsigned(cur_null>>32),unsigned(cur_null));
    denali_hex4(base,3,"      X17H          X17L          N2H           MFLG",
        unsigned(x17>>32),unsigned(x17),unsigned(n26_null>>32),mflg);
    char r4[80]=" CALL";
    for (unsigned i=0;i<7 && i<n;i++) hex(r4+5+9*i,calls[i]);
    render(base+4*width*4*rows,r4,false);
    denali_hex4(base,5,"      S16A          S16B          TCRL          TFIX",
        unsigned(br_first),unsigned(br_second),unsigned(tcr),
        unsigned(__atomic_load_n(&denali_exit_info[97],__ATOMIC_RELAXED)));
    denali_hex4(base,6,"      V26H          V25H          AKL           NKL",
        unsigned(__atomic_load_n(&denali_exit_info[100],__ATOMIC_RELAXED)>>32),
        unsigned(__atomic_load_n(&denali_exit_info[101],__ATOMIC_RELAXED)>>32),
        unsigned(akl),unsigned(native_pac_keys[4]));
    const uint64_t flar=__atomic_load_n(&denali_exit_info[64],__ATOMIC_RELAXED);
    const uint64_t fpc=__atomic_load_n(&denali_exit_info[65],__ATOMIC_RELAXED);
    denali_hex4(base,13,"      UAL           UAH           UPL           UPH",
        unsigned(flar),unsigned(flar>>32),unsigned(fpc),unsigned(fpc>>32));
    denali_hex4(base,14,"      UES           KRC           UCN           UHC",
        unsigned(__atomic_load_n(&denali_exit_info[66],__ATOMIC_RELAXED)),
        unsigned(__atomic_load_n(&denali_exit_info[67],__ATOMIC_RELAXED)),
        unsigned(__atomic_load_n(&denali_exit_info[68],__ATOMIC_RELAXED)),
        unsigned(__atomic_load_n(&denali_exit_info[76],__ATOMIC_RELAXED)));
    (void)x0;
    ssd09::barrier();
}
'''


def sources(end):
    out = previous.sources(end)
    pmap = one(out['pmap.c'], PMAP_ANCHOR, PMAP_HOOK)
    out['pmap.c'] = pmap
    out['sleh.c'] = one(out['sleh.c'], previous.SLEH_REC_ANCHOR, SLEH_KEY_HOOK)
    cpu = out['ArmCpu.cpp']
    require(cpu.count(FAULT_STATE_START) == 1 and cpu.count(PANIC_MAP_ANCHOR) == 1,
            'Z29 fault_state replacement anchors not unique')
    i1 = cpu.index(FAULT_STATE_START)
    i2 = cpu.index(PANIC_MAP_ANCHOR, i1)
    out['ArmCpu.cpp'] = cpu[:i1] + NEW_FAULT_STATE + cpu[i2:]
    return out


def verify(work, *, generate=sources):
    # Z22 verify checks Z22..Z13 sources without Z23-Z28 fault_state row templates.
    z22 = previous
    while z22.__name__ != 'denali_26c91_z22_user39':
        z22 = z22.previous
    report = z22.verify(work, generate=generate)
    import denali_26c91_z26_bastion as z26b
    d = work/PROFILE
    pmap = (d/'pmap.c').read_text()
    sleh = (d/'sleh.c').read_text()
    cpu = (d/'ArmCpu.cpp').read_text()
    ke = (d/'kern_exit.c').read_text()
    kobject = (d/'ipc_kobject.c').read_text()
    stack = (d/'stack.c').read_text()

    require(pmap.count('void\npmap_init(\n\tvoid)\n{') == 1 and
            pmap.count('__atomic_store_n(&denali_exit_info[104], 0x5A29C0DEULL, __ATOMIC_RELEASE);') == 1 and
            pmap.count('denali_exit_info[97] = tcr1;') == 1 and
            pmap.index('msr tcr_el1, %0') < pmap.index('denali_exit_info[97] = tcr1;') and
            pmap.startswith('#define DENALI_PER_PMAP_ATTR 1\n') and
            'const struct page_table_attr pmap_pt_attr_4k_39 = {' in pmap,
            'Z29 pmap.c T0SZ pre-init hook missing')

    require(sleh.count('uint64_t z29_kl = 0;') == 1 and
            sleh.count('__asm__ volatile("mrs %0, APDAKeyLo_EL1" : "=r"(z29_kl));') == 1 and
            sleh.count('denali_exit_info[92], __ATOMIC_RELAXED) + 1') == 1 and
            sleh.count('extern uint64_t denali_exit_info[128];') == 1 and
            sleh.count('__atomic_store_n(&denali_exit_info[64], denali_dfar, __ATOMIC_RELAXED);') == 1 and
            sleh.count('__atomic_store_n(&denali_exit_info[72], denali_dfar, __ATOMIC_RELAXED);') == 1 and
            sleh.startswith('#define DENALI_USER_T0SZ 25\n'), 'Z29 sleh.c hooks incomplete')

    require(ke.count(previous.KE_ARRAY_NEW) == 1 and
            ke.count('denali_exit_info[80] = denali_ut') == 1 and
            ke.count('__atomic_store_n(&denali_exit_info[0], ' + EXIT_MAGIC_C + ', __ATOMIC_RELEASE);') == 1 and
            kobject.count('denali_ip_label_soft(ipc_port_t port)') == 1 and
            stack.count('denali_stack_ok_base(vm_offset_t stack)') == 1 and
            'uint64_t denali_bastion_diag[8] __attribute__((aligned(64)));' in stack,
            'inherited Z24/Z25/Z28 capture hooks missing')

    require(cpu.count('extern "C" uint64_t native_pac_keys[11];') == 1 and
            cpu.count('static uint32_t z29_fault_drawn=0;') == 1 and
            cpu.count('static bool denali_exit_rows(uintptr_t base)') == 1 and
            cpu.count('if (denali_exit_rows(base)) return;') == 1 and
            cpu.count('extern "C" void denali_fault_state(const uint64_t *s)') == 2 and
            'if (akl==native_pac_keys[4]) mflg|=0x10000U;' in cpu and
            all(('"' + t + '"') in cpu for t in (
                '      X16H          X16L          PKH           PKL',
                '      X17H          X17L          N2H           MFLG',
                '      S16A          S16B          TCRL          TFIX',
                '      V26H          V25H          AKL           NKL',
                '      UAL           UAH           UPL           UPH',
                '      UES           KRC           UCN           UHC',
            )) and
            'char r2[80]="      NS            CLO           CHI           CSF";' in cpu and
            'if (denali_exit_rows(base)) return;' in cpu,
            'Z29 ArmCpu.cpp fault panel incomplete')

    inputs = (d/'link.filelist').read_text().splitlines()
    for obj in ('kern_exit.o', 'sleh.o', 'stack.o', 'ipc_kobject.o', 'pmap.o'):
        require([p for p in inputs if p.endswith('/' + obj)] == [str(d/obj)] and
                (d/obj).is_file(), f'{obj} recompiled object link check failed')
    syms = set(subprocess.check_output(
        ['xcrun', 'nm', '-gUj', d/'mach.development.bcm2837'], text=True, timeout=30).splitlines())
    require({'_denali_exit_info', '_denali_bastion_diag', '_denali_fault_state', '_native_pac_keys'} <= syms,
            'missing Z29 native kernel symbols')
    kernel = work/(PROFILE + '-fileset')/'kernel.macho'
    raw = kernel.read_bytes()
    for t in ('      X16H          X16L          PKH           PKL',
              '      X17H          X17L          N2H           MFLG',
              '      S16A          S16B          TCRL          TFIX',
              '      V26H          V25H          AKL           NKL',
              '      UAL           UAH           UPL           UPH',
              '      UES           KRC           UCN           UHC'):
        require((t + '\0').encode() in raw, f'Z29 row template missing from kernel.macho: {t}')
    bst_func_va, _bva, _dva, segs, packed = z26b.expected_patch(kernel)
    fo = z26b.va_to_fileoff(segs, bst_func_va + 0x20)
    require(raw[fo:fo+len(packed)] == packed, 'Z26 bastion binary patch missing in Z29 kernel.macho')
    require('if ((info>>28)==6) return "EXEC FAIL ERRNO";' in cpu and
            kobject.count('denali_ip_label_soft(ipc_port_t port)') == 1,
            'Z24 exec-fail label or soft teardown missing')
    return report


if __name__ == '__main__':
    os.umask(0o077)
    require(sys.argv[1:] == ['--build'], 'only build Z29')
    import denali_26c91_z29_pacfix as driver
    work = rk.build(INITIAL, generate=driver.sources, extra_units=driver.EXTRA, tag='z29',
                    storage_inputs=members, denali_gop=True, denali_cover=True, denali_aes=True, image4_pair=True)
    previous.BASTION_PATCH(work)
    package = loader.package(work, driver.sources, 'Z29')
    print('Z29 packaged:', package.name, sha(package/'bundle.json'), flush=True)
