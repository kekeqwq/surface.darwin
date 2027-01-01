"""Z27: capture PID 1 exit reason into denali_exit_info[64] and render it on protected rows.

Z26 live (evidence/denali-26c91-z26-live.json, IMG_0349) proved the Z26 non-trapping
_bastion_profile_retain_transient post-link patch worked completely (125 calls, no
autda trap, BSN CNT = 0x7D) and launchd exec'd /sbin/launchd and ran in EL0
(S240 INIT EXEC RETURNED, INFO 5, init_stage 5, exec_stage 0x20010000), following the
exact Z18-Z21 userspace trajectory (CALLS 0x164, SVC 0x1A3, OTHER EC 0x24000379,
16 sysctl queries, last sysctl returned 0) without Z21's 38-bit pmap illegal-VA
panic (Z22's 39-bit user pmap is active).  PID 1 then terminated with a structured
exit reason and panicked in proc_handle_critical_exit (PANIC CALL 052F1960 =
return after bl _panic_with_options at 0x52F195C in _proc_prepareexit.cold.2;
FORMAT 0x00280751 = "%s %s -- exit reason namespace %d subcode 0x%llx
description: %.800s", p->p_exit_reason != OS_REASON_NULL branch).
last_bsd = 0x004A0000 (mprotect(74) returned err 0, NOT 0x0001FFFF from BSD exit(1))
shows launchd did not exit via BSD syscall 1: it was killed by a signal/code-signing
policy or terminated via a Mach/exit-reason path.

Z27 keeps Z26's bastion post-link patch and Z25's stack self-healing and adds:
  1. Recompiled bsd/kern/kern_exit.c (source_units entry ('kern_exit', ('bsd','kern'))):
     global `uint64_t denali_exit_info[64] __attribute__((aligned(64)));`.
     In proc_handle_critical_exit right after exit_reason_get_string_desc():
       if (p == initproc && denali_exit_info[0] == 0):
         [1] = osr_namespace (or 0 if OS_REASON_NULL)
         [2] = osr_code (64-bit subcode)
         [3] = (uint32_t)rv (raw status)
         [4] = (uint32_t)proc_getcsflags(p) (CS_KILLED is 0x01000000)
         [5] = (WEXITSTATUS(rv) << 16) | (WTERMSIG(rv) & 0xff)
         [6] = (uintptr_t)p->p_exit_reason
         [7] = description byte length copied (0..384)
         [8..55] = first 384 bytes of exit_reason description string
         [56]    = first 8 bytes of p->p_name (ASCII), [57] = next 8 bytes
     Layout used (verified non-overlapping):
         [0]  magic 0x4558495450494431ULL ("EXITPID1"), release store LAST
         [1]  namespace, [2] code64, [3] rv, [4] csflags, [5] sigst, [6] reason ptr
         [7]  desc length (0..384)
         [8..55] 384 description bytes (48 uint64 words * 8 bytes)
         [56] first 8 bytes of p->p_name, [57] next 8 bytes of p->p_name
         [58] proc_getpid(p), [59] initproc_spawned
     Only plain stores + atomic release store of slot 0: no cross-module bl calls.

  2. ArmCpu.cpp renders denali_exit_rows(base) (only when magic matches):
       row 2 : "      NS            CLO           CHI           CSF" hex 11/25/39/53
               + proc name (8 chars) at offset 62
       rows 3-6  : " DESC1".." DESC4" + 64 uppercase glyph-safe chars each (bytes 0-255)
       row 7 : "      RV            GST           ERP           LEN" hex 11/25/39/53
               (rv, sigst, exit_reason ptr low32, desc length) + proc name at 62
       rows 13-14: " DESC5"/" DESC6" + 64 chars each (bytes 256-383)
     Font supports only 0-9, A-Z, '.', '_', '-', and space; description bytes are
     uppercased and sanitized accordingly.

  3. Anti-overwrite protection so a subsequent nested panic cannot destroy evidence:
       - denali_panic_line calls denali_exit_rows(base) right after log_rows(base);
       - denali_fault_state checks magic via denali_exit_rows(base): if true it
         redraws ONLY those exit rows and returns immediately;
       - denali_panic_map returns immediately when magic is set;
       - draw() and denali_abort_line already honor panic_drawn (rows 0-1 frozen).
     Rows 8-12 and 15-18 remain log_rows output (PID1/EXEC/SVC/QUERY/AES/etc.).

Z27 reuses Z26's apply_bastion_patch on the converged kernel.macho (dynamically
resolved symbols, no new branch stubs -> linked branches remain 291 and trustcache
is unchanged).  Internal disk stays read-only; independent USB boot entry kept.
"""
import os
import subprocess
import sys

import denali_26c91_z26_bastion as previous
import denali_26c91_launch
from denali_26c91_image_services import one
from denali_26c91_yoga_aes import INITIAL, PROFILE, loader, require, rk, members, sha

XNU = previous.XNU
BSD = denali_26c91_launch.BSD
EXTRA = tuple(previous.EXTRA) + (('kern_exit', 'kern_exit.c', BSD),)

EXIT_MAGIC = 0x4558495450494431
EXIT_MAGIC_C = '0x4558495450494431ULL'
BASTION_PATCH = previous.apply_bastion_patch

EXIT_GLOBAL_ANCHOR = 'static void\nproc_handle_critical_exit(proc_t p, int rv)\n{'
EXIT_GLOBAL = (
    'uint64_t denali_exit_info[64] __attribute__((aligned(64)));\n\n'
    + EXIT_GLOBAL_ANCHOR
)

EXIT_DESC_ANCHOR = '\tchar *exit_reason_desc = exit_reason_get_string_desc(p->p_exit_reason);\n'
EXIT_DESC_HOOK = (
    EXIT_DESC_ANCHOR
    + '\tif (p == initproc && __atomic_load_n(&denali_exit_info[0], __ATOMIC_RELAXED) == 0) {\n'
    + '\t\tconst char *denali_ds = exit_reason_desc ? exit_reason_desc : "none";\n'
    + '\t\tunsigned char *denali_bytes = (unsigned char *)&denali_exit_info[8];\n'
    + '\t\tunsigned denali_dlen = 0;\n'
    + '\t\tuint64_t denali_nm0 = 0, denali_nm1 = 0;\n'
    + '\t\twhile (denali_dlen < 384 && denali_ds[denali_dlen] != 0) {\n'
    + '\t\t\tdenali_bytes[denali_dlen] = (unsigned char)denali_ds[denali_dlen];\n'
    + '\t\t\tdenali_dlen++;\n'
    + '\t\t}\n'
    + '\t\tfor (unsigned k = 0; k < 16 && p->p_name[k]; k++) {\n'
    + '\t\t\tif (k < 8) denali_nm0 |= (uint64_t)(unsigned char)p->p_name[k] << (8 * k);\n'
    + '\t\t\telse denali_nm1 |= (uint64_t)(unsigned char)p->p_name[k] << (8 * (k - 8));\n'
    + '\t\t}\n'
    + '\t\tdenali_exit_info[1] = p->p_exit_reason ? (uint64_t)(uint32_t)p->p_exit_reason->osr_namespace : 0;\n'
    + '\t\tdenali_exit_info[2] = p->p_exit_reason ? (uint64_t)p->p_exit_reason->osr_code : 0;\n'
    + '\t\tdenali_exit_info[3] = (uint64_t)(uint32_t)rv;\n'
    + '\t\tdenali_exit_info[4] = (uint64_t)(uint32_t)proc_getcsflags(p);\n'
    + '\t\tdenali_exit_info[5] = ((uint64_t)WEXITSTATUS(rv) << 16) | (uint64_t)(WTERMSIG(rv) & 0xff);\n'
    + '\t\tdenali_exit_info[6] = (uint64_t)(uintptr_t)p->p_exit_reason;\n'
    + '\t\tdenali_exit_info[7] = (uint64_t)denali_dlen;\n'
    + '\t\tdenali_exit_info[56] = denali_nm0;\n'
    + '\t\tdenali_exit_info[57] = denali_nm1;\n'
    + '\t\tdenali_exit_info[58] = (uint64_t)(unsigned)proc_getpid(p);\n'
    + '\t\tdenali_exit_info[59] = (uint64_t)(initproc_spawned ? 1U : 0U);\n'
    + '\t\t__atomic_store_n(&denali_exit_info[0], ' + EXIT_MAGIC_C + ', __ATOMIC_RELEASE);\n'
    + '\t}\n'
)


def kern_exit_source():
    src = (XNU/'bsd/kern/kern_exit.c').read_text()
    src = one(src, EXIT_GLOBAL_ANCHOR, EXIT_GLOBAL)
    src = one(src, EXIT_DESC_ANCHOR, EXIT_DESC_HOOK)
    return src


CPU_DECL_ANCHOR = 'extern "C" void denali_fault_state(const uint64_t *s);\n'
CPU_DECL = (
    'extern "C" uint64_t denali_exit_info[64];\n'
    'static inline char denali_clean_ch(unsigned char c) {\n'
    '    if (c>=\'a\' && c<=\'z\') c=(unsigned char)(c-\'a\'+\'A\');\n'
    '    if (!((c>=\'A\' && c<=\'Z\') || (c>=\'0\' && c<=\'9\') || c==\'.\' || c==\'_\' || c==\'-\')) c=\' \';\n'
    '    return (char)c;\n'
    '}\n'
    'static bool denali_exit_rows(uintptr_t base) {\n'
    '    if (__atomic_load_n(&denali_exit_info[0],__ATOMIC_ACQUIRE)!=' + EXIT_MAGIC_C + ') return false;\n'
    '    char r2[80]="      NS            CLO           CHI           CSF";\n'
    '    hex(r2+11,unsigned(__atomic_load_n(&denali_exit_info[1],__ATOMIC_RELAXED)));\n'
    '    const uint64_t cd=__atomic_load_n(&denali_exit_info[2],__ATOMIC_RELAXED);\n'
    '    hex(r2+25,unsigned(cd));\n'
    '    hex(r2+39,unsigned(cd>>32));\n'
    '    hex(r2+53,unsigned(__atomic_load_n(&denali_exit_info[4],__ATOMIC_RELAXED)));\n'
    '    const uint64_t nm0=__atomic_load_n(&denali_exit_info[56],__ATOMIC_RELAXED);\n'
    '    for (unsigned j=0;j<8;j++) r2[62+j]=denali_clean_ch((unsigned char)((nm0>>(8*j))&0xffULL));\n'
    '    render(base+2*width*4*rows,r2,false);\n'
    '    const char *tags[6]={" DESC1"," DESC2"," DESC3"," DESC4"," DESC5"," DESC6"};\n'
    '    const unsigned rowno[6]={3,4,5,6,13,14};\n'
    '    for (unsigned k=0;k<6;k++) {\n'
    '        char d[80];\n'
    '        for (unsigned j=0;j<80;j++) d[j]=\' \';\n'
    '        for (unsigned j=0;j<6;j++) d[j]=tags[k][j];\n'
    '        for (unsigned j=0;j<64;j++) {\n'
    '            const unsigned idx=k*64+j;\n'
    '            const uint64_t w=__atomic_load_n(&denali_exit_info[8+(idx>>3)],__ATOMIC_RELAXED);\n'
    '            d[6+j]=denali_clean_ch((unsigned char)((w>>(8*(idx&7U)))&0xffULL));\n'
    '        }\n'
    '        render(base+rowno[k]*width*4*rows,d,false);\n'
    '    }\n'
    '    char r7[80]="      RV            GST           ERP           LEN";\n'
    '    hex(r7+11,unsigned(__atomic_load_n(&denali_exit_info[3],__ATOMIC_RELAXED)));\n'
    '    hex(r7+25,unsigned(__atomic_load_n(&denali_exit_info[5],__ATOMIC_RELAXED)));\n'
    '    hex(r7+39,unsigned(__atomic_load_n(&denali_exit_info[6],__ATOMIC_RELAXED)));\n'
    '    hex(r7+53,unsigned(__atomic_load_n(&denali_exit_info[7],__ATOMIC_RELAXED)));\n'
    '    for (unsigned j=0;j<8;j++) r7[62+j]=denali_clean_ch((unsigned char)((nm0>>(8*j))&0xffULL));\n'
    '    render(base+7*width*4*rows,r7,false);\n'
    '    ssd09::barrier();\n'
    '    return true;\n'
    '}\n'
    + CPU_DECL_ANCHOR
)

FAULT_ANCHOR = (
    'extern "C" void denali_fault_state(const uint64_t *s);\n'
    'extern "C" void denali_fault_state(const uint64_t *s) {\n'
    '    const uintptr_t base=__atomic_load_n(&surface,__ATOMIC_ACQUIRE);\n'
    '    if (!base || !s) return;\n'
)
FAULT_HOOK = FAULT_ANCHOR.replace(
    '    if (!base || !s) return;\n',
    '    if (!base || !s) return;\n'
    '    if (denali_exit_rows(base)) return;\n',
)

MAP_ANCHOR = (
    '    const uintptr_t base = __atomic_load_n(&surface, __ATOMIC_ACQUIRE);\n'
    '    if (!base) return;\n'
    '    (void)pc;\n'
)
MAP_HOOK = (
    '    const uintptr_t base = __atomic_load_n(&surface, __ATOMIC_ACQUIRE);\n'
    '    if (!base) return;\n'
    '    if (__atomic_load_n(&denali_exit_info[0],__ATOMIC_ACQUIRE)==' + EXIT_MAGIC_C + ') return;\n'
    '    (void)pc;\n'
)

PANIC_ANCHOR = (
    '    render(base+width*4*rows,text,true);\n'
    '    log_rows(base);\n'
    '    ssd09::barrier();\n'
    '}\n'
    'static void draw('
)
PANIC_HOOK = PANIC_ANCHOR.replace(
    '    log_rows(base);\n',
    '    log_rows(base);\n'
    '    denali_exit_rows(base);\n',
)


def sources(end):
    out = previous.sources(end)
    out['kern_exit.c'] = kern_exit_source()
    cpu = out['ArmCpu.cpp']
    cpu = one(cpu, CPU_DECL_ANCHOR, CPU_DECL)
    cpu = one(cpu, FAULT_ANCHOR, FAULT_HOOK)
    cpu = one(cpu, MAP_ANCHOR, MAP_HOOK)
    cpu = one(cpu, PANIC_ANCHOR, PANIC_HOOK)
    out['ArmCpu.cpp'] = cpu
    return out


def verify(work, *, generate=sources):
    report = previous.verify(work, generate=generate)
    d = work/PROFILE
    ke = (d/'kern_exit.c').read_text()
    cpu = (d/'ArmCpu.cpp').read_text()
    require('uint64_t denali_exit_info[64] __attribute__((aligned(64)));' in ke and
            ke.count('denali_exit_info') >= 15 and
            EXIT_MAGIC_C in ke and
            'exit_reason_get_string_desc(p->p_exit_reason);' in ke and
            'p->p_exit_reason->osr_namespace' in ke and
            'p->p_exit_reason->osr_code' in ke and
            '__atomic_store_n(&denali_exit_info[0], ' + EXIT_MAGIC_C + ', __ATOMIC_RELEASE);' in ke,
            'missing Z27 kern_exit.c exit info capture')
    require(cpu.count('extern "C" uint64_t denali_exit_info[64];') == 1 and
            cpu.count('static bool denali_exit_rows(uintptr_t base)') == 1 and
            cpu.count('denali_exit_rows(base)') == 2 and
            cpu.count('if (denali_exit_rows(base)) return;') == 1 and
            cpu.count('if (__atomic_load_n(&denali_exit_info[0],__ATOMIC_ACQUIRE)==' + EXIT_MAGIC_C + ') return;') == 1 and
            cpu.count('char r2[80]="      NS            CLO           CHI           CSF";') == 1 and
            cpu.count('char r7[80]="      RV            GST           ERP           LEN";') == 1 and
            all(('" DESC%d"' % i) in cpu for i in range(1, 7)),
            'missing Z27 protected exit panel rows')
    inputs = (d/'link.filelist').read_text().splitlines()
    require([p for p in inputs if p.endswith('/kern_exit.o')] == [str(d/'kern_exit.o')] and
            (d/'kern_exit.o').is_file() and
            (d/'stack.o').is_file(),
            'kern_exit.o not recompiled or stack.o missing')
    syms = set(subprocess.check_output(
        ['xcrun', 'nm', '-gUj', d/'mach.development.bcm2837'], text=True, timeout=30).splitlines())
    require({'_denali_exit_info', '_denali_bastion_diag', '_denali_fault_state'} <= syms,
            'missing Z27 global symbol in native kernel')
    kernel = work/(PROFILE + '-fileset')/'kernel.macho'
    raw = kernel.read_bytes()
    require((b'      NS            CLO           CHI           CSF\0' in raw) and
            (b'      RV            GST           ERP           LEN\0' in raw) and
            (b' DESC1\0' in raw) and (b' DESC6\0' in raw),
            'Z27 exit row templates missing from kernel.macho')
    return report


if __name__ == '__main__':
    os.umask(0o077)
    require(sys.argv[1:] == ['--build'], 'only build Z27')
    import denali_26c91_z27_exitreason as driver
    work = rk.build(INITIAL, generate=driver.sources, extra_units=driver.EXTRA, tag='z27',
                    storage_inputs=members, denali_gop=True, denali_cover=True, denali_aes=True, image4_pair=True)
    previous.apply_bastion_patch(work)
    package = loader.package(work, driver.sources, 'Z27')
    print('Z27 packaged:', package.name, sha(package/'bundle.json'), flush=True)
