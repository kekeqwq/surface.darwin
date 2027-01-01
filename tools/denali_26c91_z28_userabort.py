"""Z28: capture the user-mode fault behind launchd's SIGSEGV and display it.

Z27 live (evidence/denali-26c91-z27-live.json, IMG_0350) proved:
  * Z27's anti-overwrite panel works (exit rows stayed intact, DESC5/6 blank);
  * launchd execs /sbin/launchd, runs in EL0 and reaches the exact Z18-Z21/Z26
    stopping point after sysctl #16 (MIB 0x000100A8, stage 0x0A000000 returned 0,
    last_bsd = 0x004A0000 mprotect(74) err 0, PID1/STG = 5, exec_stage 0x20010000);
  * Z21's 38-bit pmap illegal-VA panic does NOT recur (Z22's 39-bit user pmap);
  * Instead launchd is killed by SIGSEGV: exit reason namespace 2 = OS_REASON_SIGNAL,
    subcode 11 = SIGSEGV, rv = 0xB (WTERMSIG = 11, WEXITSTATUS = 0), description
    fallback "NONE" (no EXIT_REASON_USER_DESC in signal reason), csflags 0x22014A01
    with CS_KILLED (0x01000000) clear and CS_VALID/CS_SIGNED set;
  * userspace trajectory: CALLS 0x163, SVC 0x1A2, OTHER EC 0x24000379
    (last_ec = 0x24 = ESR_EC_DABORT_EL0, other_count = 0x379 = 889), QUERIES 16.

We still need the faulting address, faulting user PC and why the access failed.
Z28 records both layers of telemetry without adding any cross-module bl calls:

  A. sleh.c handle_user_abort() (already recompiled via EXTRA 'sleh'):
     right before `boot_progress_user_abort(state, esr, fault_addr);` (single
     choke point for every user memory abort that vm_fault could not resolve and
     is about to be delivered as a Mach exception to the task) stores into
     denali_exit_info[64..79] (plain RELAXED atomic u64 loads/stores):
       [64] last fault_addr (FAR, full 64-bit)
       [65] last get_saved_state_pc(state) (faulting EL0 PC, full 64-bit)
       [66] last esr (full ESR: EC in bits 31:26, ISS/DFSC/WnR in bits 24:0)
       [67] last codes[0] (vm_fault result kern_return_t, or fault code)
       [68] total unhandled user abort count reaching this point
       [72] max fault_addr (FAR) seen in an unhandled user abort (full 64-bit)
       [73] ESR at max FAR
       [74] codes[0] at max FAR
       [75] user PC at max FAR
       [76] count of unhandled user aborts with FAR >= 0x4000000000 (256 GiB)
       [77] last fault_type (vm_prot_t)
       [78] last fault_code (fault_status_t, low bits = ESR ISS fault status)

  B. kern_exit.c proc_handle_critical_exit() (recompiled since Z27):
     - denali_exit_info array enlarged from [64] to [128] (slots [8..55] desc and
       [56..59] name unchanged so DESC1 / NS / RV rows stay compatible);
     - before magic release store, captures from get_bsdthread_info(current_thread()):
       [80] uu_exception (Mach exception type from handle_ux_exception; 1 = EXC_BAD_ACCESS)
       [81] uu_code (mach_exception_code_t from handle_ux_exception, e.g. KERN_INVALID_ADDRESS)
       [82] uu_subcode (64-bit mach_exception_subcode_t = fault address passed to threadsignal)
       [84] p->p_exit_reason->osr_flags (0x4 = FROM_USERSPACE syscall; 0x400 = SHAREDREGION_FAULT)

  C. ArmCpu.cpp denali_exit_rows() (replaces Z27's body, same external contract):
     keeps row 2 (NS/CLO/CHI/CSF + proc name) and row 7 (RV/GST/ERP/LEN + proc name),
     draws row 14 DESC1 text, and uses rows 3, 4, 5, 6, 13 for compact 32-bit hex
     fields at offsets 11/25/39/53:
       row 3 : FL (last FAR lo32), FH (FAR hi32), ESR (last ESR low32), KRC (codes[0])
       row 4 : PL (last PC lo32), PH (PC hi32), CNT (unhandled count), FLG (osr_flags)
       row 5 : ML (max FAR lo32), MH (max FAR hi32), MES (max ESR), MKC (max codes[0])
       row 6 : XL (max-PC lo32), XH (max-PC hi32), HC (FAR>=256GiB count), FT (fault_type)
       row 13: UL (uu_subcode lo32), UH (uu_subcode hi32), UEX (uu_exception), UCD (uu_code)
     Inherits Z27's anti-overwrite wiring unchanged: denali_panic_line calls
     denali_exit_rows after log_rows; denali_fault_state calls denali_exit_rows and
     returns immediately when true; denali_panic_map returns early when magic set;
     rows 8-12 stay log_rows (PID1, EXEC/CALLS, SVC/OTHER EC/PID1 BSD, LAST ERR/REGION,
     QUERY) and row 0/1 stay frozen by panic_drawn.

  D. Z26 bastion non-trapping post-link patch reused unchanged (branches stay 291,
     trustcache and read-only internal disk policy unchanged).
"""
import os
import subprocess
import sys

import denali_26c91_z27_exitreason as previous
from denali_26c91_image_services import one
from denali_26c91_yoga_aes import INITIAL, PROFILE, loader, require, rk, members, sha

EXIT_MAGIC = previous.EXIT_MAGIC
EXIT_MAGIC_C = previous.EXIT_MAGIC_C
EXTRA = tuple(previous.EXTRA)
BASTION_PATCH = previous.BASTION_PATCH

KE_ARRAY_OLD = 'uint64_t denali_exit_info[64] __attribute__((aligned(64)));'
KE_ARRAY_NEW = 'uint64_t denali_exit_info[128] __attribute__((aligned(64)));'

KE_STORE_ANCHOR = ('\t\t__atomic_store_n(&denali_exit_info[0], ' + EXIT_MAGIC_C +
                   ', __ATOMIC_RELEASE);\n')
KE_STORE_EXTRA = (
    '\t\tstruct uthread *denali_ut = get_bsdthread_info(current_thread());\n'
    + '\t\tdenali_exit_info[80] = denali_ut ? (uint64_t)(uint32_t)denali_ut->uu_exception : 0;\n'
    + '\t\tdenali_exit_info[81] = denali_ut ? (uint64_t)(uint32_t)denali_ut->uu_code : 0;\n'
    + '\t\tdenali_exit_info[82] = denali_ut ? (uint64_t)denali_ut->uu_subcode : 0;\n'
    + '\t\tdenali_exit_info[84] = p->p_exit_reason ? (uint64_t)p->p_exit_reason->osr_flags : 0;\n'
    + KE_STORE_ANCHOR
)


def kern_exit_source():
    src = previous.kern_exit_source()
    src = one(src, KE_ARRAY_OLD, KE_ARRAY_NEW)
    src = one(src, KE_STORE_ANCHOR, KE_STORE_EXTRA)
    return src


SLEH_DECL_ANCHOR = 'static void\nhandle_user_abort(arm_saved_state_t *state, uint64_t esr, vm_offset_t fault_addr,\n'
SLEH_DECL_HOOK = 'extern uint64_t denali_exit_info[128];\n' + SLEH_DECL_ANCHOR

SLEH_REC_ANCHOR = '\tboot_progress_user_abort(state, esr, fault_addr);\n'
SLEH_REC_HOOK = (
    '\t{\n'
    + '\t\tuint64_t denali_dfar = (uint64_t)fault_addr;\n'
    + '\t\tuint64_t denali_dpc = (uint64_t)get_saved_state_pc(state);\n'
    + '\t\tuint64_t denali_desr = (uint64_t)esr;\n'
    + '\t\tuint64_t denali_dkrc = (uint64_t)(uint32_t)codes[0];\n'
    + '\t\tuint64_t denali_dcnt = __atomic_load_n(&denali_exit_info[68], __ATOMIC_RELAXED) + 1;\n'
    + '\t\t__atomic_store_n(&denali_exit_info[68], denali_dcnt, __ATOMIC_RELAXED);\n'
    + '\t\t__atomic_store_n(&denali_exit_info[64], denali_dfar, __ATOMIC_RELAXED);\n'
    + '\t\t__atomic_store_n(&denali_exit_info[65], denali_dpc, __ATOMIC_RELAXED);\n'
    + '\t\t__atomic_store_n(&denali_exit_info[66], denali_desr, __ATOMIC_RELAXED);\n'
    + '\t\t__atomic_store_n(&denali_exit_info[67], denali_dkrc, __ATOMIC_RELAXED);\n'
    + '\t\t__atomic_store_n(&denali_exit_info[77], (uint64_t)(unsigned)fault_type, __ATOMIC_RELAXED);\n'
    + '\t\t__atomic_store_n(&denali_exit_info[78], (uint64_t)(unsigned)fault_code, __ATOMIC_RELAXED);\n'
    + '\t\tif (denali_dfar > __atomic_load_n(&denali_exit_info[72], __ATOMIC_RELAXED)) {\n'
    + '\t\t\t__atomic_store_n(&denali_exit_info[72], denali_dfar, __ATOMIC_RELAXED);\n'
    + '\t\t\t__atomic_store_n(&denali_exit_info[73], denali_desr, __ATOMIC_RELAXED);\n'
    + '\t\t\t__atomic_store_n(&denali_exit_info[74], denali_dkrc, __ATOMIC_RELAXED);\n'
    + '\t\t\t__atomic_store_n(&denali_exit_info[75], denali_dpc, __ATOMIC_RELAXED);\n'
    + '\t\t}\n'
    + '\t\tif (denali_dfar >= 0x4000000000ULL) {\n'
    + '\t\t\tuint64_t denali_hcnt = __atomic_load_n(&denali_exit_info[76], __ATOMIC_RELAXED) + 1;\n'
    + '\t\t\t__atomic_store_n(&denali_exit_info[76], denali_hcnt, __ATOMIC_RELAXED);\n'
    + '\t\t}\n'
    + '\t}\n'
    + SLEH_REC_ANCHOR
)

CPU_DECL_ANCHOR = previous.CPU_DECL_ANCHOR
NEW_CPU_DECL = (
    'extern "C" uint64_t denali_exit_info[128];\n'
    'static inline char denali_clean_ch(unsigned char c) {\n'
    '    if (c>=\'a\' && c<=\'z\') c=(unsigned char)(c-\'a\'+\'A\');\n'
    '    if (!((c>=\'A\' && c<=\'Z\') || (c>=\'0\' && c<=\'9\') || c==\'.\' || c==\'_\' || c==\'-\')) c=\' \';\n'
    '    return (char)c;\n'
    '}\n'
    'static void denali_hex4(uintptr_t base, unsigned rowno, const char *tmpl,\n'
    '    unsigned a, unsigned b, unsigned c, unsigned d) {\n'
    '    char r[80];\n'
    '    for (unsigned i=0;i<80;i++) r[i]=tmpl[i];\n'
    '    hex(r+11,a); hex(r+25,b); hex(r+39,c); hex(r+53,d);\n'
    '    render(base+rowno*width*4*rows,r,false);\n'
    '}\n'
    'static bool denali_exit_rows(uintptr_t base) {\n'
    '    if (__atomic_load_n(&denali_exit_info[0],__ATOMIC_ACQUIRE)!=' + EXIT_MAGIC_C + ') return false;\n'
    '    const uint64_t cd=__atomic_load_n(&denali_exit_info[2],__ATOMIC_RELAXED);\n'
    '    const uint64_t nm0=__atomic_load_n(&denali_exit_info[56],__ATOMIC_RELAXED);\n'
    '    const uint64_t flar=__atomic_load_n(&denali_exit_info[64],__ATOMIC_RELAXED);\n'
    '    const uint64_t fpc=__atomic_load_n(&denali_exit_info[65],__ATOMIC_RELAXED);\n'
    '    const uint64_t mfar=__atomic_load_n(&denali_exit_info[72],__ATOMIC_RELAXED);\n'
    '    const uint64_t mpc=__atomic_load_n(&denali_exit_info[75],__ATOMIC_RELAXED);\n'
    '    const uint64_t usub=__atomic_load_n(&denali_exit_info[82],__ATOMIC_RELAXED);\n'
    '    char r2[80]="      NS            CLO           CHI           CSF";\n'
    '    hex(r2+11,unsigned(__atomic_load_n(&denali_exit_info[1],__ATOMIC_RELAXED)));\n'
    '    hex(r2+25,unsigned(cd)); hex(r2+39,unsigned(cd>>32));\n'
    '    hex(r2+53,unsigned(__atomic_load_n(&denali_exit_info[4],__ATOMIC_RELAXED)));\n'
    '    for (unsigned j=0;j<8;j++) r2[62+j]=denali_clean_ch((unsigned char)((nm0>>(8*j))&0xffULL));\n'
    '    render(base+2*width*4*rows,r2,false);\n'
    '    denali_hex4(base,3,"      FL            FH            ESR           KRC",\n'
    '        unsigned(flar),unsigned(flar>>32),\n'
    '        unsigned(__atomic_load_n(&denali_exit_info[66],__ATOMIC_RELAXED)),\n'
    '        unsigned(__atomic_load_n(&denali_exit_info[67],__ATOMIC_RELAXED)));\n'
    '    denali_hex4(base,4,"      PL            PH            CNT           FLG",\n'
    '        unsigned(fpc),unsigned(fpc>>32),\n'
    '        unsigned(__atomic_load_n(&denali_exit_info[68],__ATOMIC_RELAXED)),\n'
    '        unsigned(__atomic_load_n(&denali_exit_info[84],__ATOMIC_RELAXED)));\n'
    '    denali_hex4(base,5,"      ML            MH            MES           MKC",\n'
    '        unsigned(mfar),unsigned(mfar>>32),\n'
    '        unsigned(__atomic_load_n(&denali_exit_info[73],__ATOMIC_RELAXED)),\n'
    '        unsigned(__atomic_load_n(&denali_exit_info[74],__ATOMIC_RELAXED)));\n'
    '    denali_hex4(base,6,"      XL            XH            HC            FT",\n'
    '        unsigned(mpc),unsigned(mpc>>32),\n'
    '        unsigned(__atomic_load_n(&denali_exit_info[76],__ATOMIC_RELAXED)),\n'
    '        unsigned(__atomic_load_n(&denali_exit_info[77],__ATOMIC_RELAXED)));\n'
    '    char r7[80]="      RV            GST           ERP           LEN";\n'
    '    hex(r7+11,unsigned(__atomic_load_n(&denali_exit_info[3],__ATOMIC_RELAXED)));\n'
    '    hex(r7+25,unsigned(__atomic_load_n(&denali_exit_info[5],__ATOMIC_RELAXED)));\n'
    '    hex(r7+39,unsigned(__atomic_load_n(&denali_exit_info[6],__ATOMIC_RELAXED)));\n'
    '    hex(r7+53,unsigned(__atomic_load_n(&denali_exit_info[7],__ATOMIC_RELAXED)));\n'
    '    for (unsigned j=0;j<8;j++) r7[62+j]=denali_clean_ch((unsigned char)((nm0>>(8*j))&0xffULL));\n'
    '    render(base+7*width*4*rows,r7,false);\n'
    '    denali_hex4(base,13,"      UL            UH            UEX           UCD",\n'
    '        unsigned(usub),unsigned(usub>>32),\n'
    '        unsigned(__atomic_load_n(&denali_exit_info[80],__ATOMIC_RELAXED)),\n'
    '        unsigned(__atomic_load_n(&denali_exit_info[81],__ATOMIC_RELAXED)));\n'
    '    {\n'
    '        char d[80];\n'
    '        for (unsigned j=0;j<80;j++) d[j]=\' \';\n'
    '        d[0]=\' \'; d[1]=\'D\'; d[2]=\'E\'; d[3]=\'S\'; d[4]=\'C\'; d[5]=\'1\';\n'
    '        for (unsigned j=0;j<64;j++) {\n'
    '            const uint64_t w=__atomic_load_n(&denali_exit_info[8+(j>>3)],__ATOMIC_RELAXED);\n'
    '            d[6+j]=denali_clean_ch((unsigned char)((w>>(8*(j&7U)))&0xffULL));\n'
    '        }\n'
    '        render(base+14*width*4*rows,d,false);\n'
    '    }\n'
    '    ssd09::barrier();\n'
    '    return true;\n'
    '}\n'
    + CPU_DECL_ANCHOR
)

# Ensure the forward declaration string 'void denali_fault_state(const uint64_t *s);'
# is NOT duplicated in NEW_CPU_DECL other than CPU_DECL_ANCHOR.


def sources(end):
    out = previous.sources(end)
    out['kern_exit.c'] = kern_exit_source()
    sleh = out['sleh.c']
    sleh = one(sleh, SLEH_DECL_ANCHOR, SLEH_DECL_HOOK)
    sleh = one(sleh, SLEH_REC_ANCHOR, SLEH_REC_HOOK)
    out['sleh.c'] = sleh
    cpu = one(out['ArmCpu.cpp'], previous.CPU_DECL, NEW_CPU_DECL)
    out['ArmCpu.cpp'] = cpu
    return out


def verify(work, *, generate=sources):
    # Z27's verify asserts exact [64] array bounds and Z27-only templates, so run the
    # common ancestor (Z26, which verifies Z25..Z22 chain + bastion binary patch) and
    # perform all Z27/Z28 capture assertions explicitly below.
    report = previous.previous.verify(work, generate=generate)
    d = work/PROFILE
    ke = (d/'kern_exit.c').read_text()
    sleh = (d/'sleh.c').read_text()
    cpu = (d/'ArmCpu.cpp').read_text()
    require(ke.count(KE_ARRAY_NEW) == 1 and
            ke.count(KE_ARRAY_OLD) == 0 and
            ke.count('denali_exit_info[80] = denali_ut') == 1 and
            ke.count('denali_exit_info[81] = denali_ut') == 1 and
            ke.count('denali_exit_info[82] = denali_ut') == 1 and
            ke.count('denali_exit_info[84] = p->p_exit_reason') == 1 and
            ke.count('__atomic_store_n(&denali_exit_info[0], ' + EXIT_MAGIC_C + ', __ATOMIC_RELEASE);') == 1 and
            ke.count('denali_exit_info[1] = p->p_exit_reason') == 1 and
            'exit_reason_get_string_desc(p->p_exit_reason);' in ke,
            'Z28 kern_exit.c capture incomplete')
    require(sleh.count('extern uint64_t denali_exit_info[128];') == 1 and
            sleh.count('__atomic_store_n(&denali_exit_info[64], denali_dfar, __ATOMIC_RELAXED);') == 1 and
            sleh.count('__atomic_store_n(&denali_exit_info[65], denali_dpc, __ATOMIC_RELAXED);') == 1 and
            sleh.count('__atomic_store_n(&denali_exit_info[72], denali_dfar, __ATOMIC_RELAXED);') == 1 and
            sleh.count('denali_dfar >= 0x4000000000ULL') == 1 and
            sleh.count(SLEH_REC_ANCHOR) == 1 and
            sleh.index('__atomic_store_n(&denali_exit_info[64], denali_dfar, __ATOMIC_RELAXED);') <
            sleh.index(SLEH_REC_ANCHOR) and
            sleh.startswith('#define DENALI_USER_T0SZ 25\n') and
            'fault_addr_bitmask(64 - DENALI_USER_T0SZ, 54)' in sleh,
            'Z28 sleh.c user abort capture incomplete')
    require(cpu.count('extern "C" uint64_t denali_exit_info[128];') == 1 and
            cpu.count('static bool denali_exit_rows(uintptr_t base)') == 1 and
            cpu.count('denali_exit_rows(base)') == 2 and
            cpu.count('if (denali_exit_rows(base)) return;') == 1 and
            cpu.count('if (__atomic_load_n(&denali_exit_info[0],__ATOMIC_ACQUIRE)==' + EXIT_MAGIC_C + ') return;') == 1 and
            all(('"' + t + '"') in cpu for t in (
                '      FL            FH            ESR           KRC',
                '      PL            PH            CNT           FLG',
                '      ML            MH            MES           MKC',
                '      XL            XH            HC            FT',
                '      UL            UH            UEX           UCD',
            )) and
            'char r2[80]="      NS            CLO           CHI           CSF";' in cpu and
            'char r7[80]="      RV            GST           ERP           LEN";' in cpu and
            cpu.count('extern "C" void denali_fault_state(const uint64_t *s)') == 2,
            'Z28 ArmCpu.cpp exit/abort rows incomplete')
    inputs = (d/'link.filelist').read_text().splitlines()
    for obj in ('kern_exit.o', 'sleh.o', 'stack.o'):
        require([p for p in inputs if p.endswith('/' + obj)] == [str(d/obj)] and
                (d/obj).is_file(), f'{obj} recompiled object link check failed')
    nm_u_sleh = set(subprocess.check_output(
        ['xcrun', 'nm', '-u', str(d/'sleh.o')], text=True, timeout=30).splitlines())
    require('_denali_exit_info' in nm_u_sleh, 'sleh.o does not reference _denali_exit_info')
    syms = set(subprocess.check_output(
        ['xcrun', 'nm', '-gUj', d/'mach.development.bcm2837'], text=True, timeout=30).splitlines())
    require({'_denali_exit_info', '_denali_bastion_diag', '_denali_fault_state'} <= syms,
            'missing Z28 global symbols in native kernel')
    kernel = work/(PROFILE + '-fileset')/'kernel.macho'
    raw = kernel.read_bytes()
    for t in ('      NS            CLO           CHI           CSF',
              '      RV            GST           ERP           LEN',
              '      FL            FH            ESR           KRC',
              '      UL            UH            UEX           UCD'):
        require((t + '\0').encode() in raw, f'Z28 row template missing from kernel.macho: {t}')
    return report


if __name__ == '__main__':
    os.umask(0o077)
    require(sys.argv[1:] == ['--build'], 'only build Z28')
    import denali_26c91_z28_userabort as driver
    work = rk.build(INITIAL, generate=driver.sources, extra_units=driver.EXTRA, tag='z28',
                    storage_inputs=members, denali_gop=True, denali_cover=True, denali_aes=True, image4_pair=True)
    previous.BASTION_PATCH(work)
    package = loader.package(work, driver.sources, 'Z28')
    print('Z28 packaged:', package.name, sha(package/'bundle.json'), flush=True)
