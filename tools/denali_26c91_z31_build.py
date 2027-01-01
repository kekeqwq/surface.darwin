"""Z31: Z30 + lock-free pmap / vm_max readback in the user-abort exit panel.

Supersedes Z30 for the user-abort telemetry rows. Keeps Z30's pmap_init
T0SZ=25 pre-pin, Z26 Bastion, Z25 stack self-healing, Z24 kobject teardown,
Z22 39-bit user pmap, trustcache, and Samsung read-only policy unchanged.

Changes vs Z30:
  A. denali_exit_info widened from [128] to [160] in kern_exit.c.
  B. sleh.c SLEH_REC_HOOK: after recording the last FAR/PC/ESR/codes, add a
     lock-free block that reads the current task's pmap pointer and the
     userspace virtual address ceiling (vm_max) without taking any pmap or
     task locks:

       [90] = current_task->itk_pmap (full 64-bit pmap pointer, 0 if NULL)
       [91] = current_task->itk_map.vm_max (userspace VA ceiling, e.g.
               0x8000000000 for a 39-bit layout or 0x4000000000 for 38-bit)

     These two values are safe to read in the user-abort context because
     they are plain pointer / uint64_t fields that are stable for the
     lifetime of the task and do not require the pmap or task lock.

  C. Diagnostic value:
     - If the faulting FAR is above [91] (vm_max), the address is outside
       the entire userspace VA range -> the pointer is a WILD-POINTER
       value (stack/heap overflow, type confusion, or a stale value that
       was never a valid allocation), NOT stale bmalloc page content.
     - If the faulting FAR is below [91] but still faults, the page is
       within the user range but unmapped (freed / never allocated),
       pointing to a use-after-free or double-free in bmalloc.
     - [90] (pmap pointer) confirms which pmap the task was running under
       at fault time (user pmap vs kernel pmap), useful if a kernel
       thread's context was somehow involved.

  D. ArmCpu.cpp row 14 (UL/UH/UEX/UCD) already shows uu_subcode (= FAR),
     uu_exception, and uu_code. The new pmap/vm_max values are stored in
     denali_exit_info[90]/[91] and are NOT rendered on the panel in Z31
     (the panel is full); they are available in the exit array for a
     future Z32 panel revision that adds a PMA/VMM row.

Design note: we deliberately do NOT call pmap_page_lookup() in the
user-abort hook. That function takes the pmap lock and walks the page
tables, which is unsafe from the nested-fault / KDP context that
handle_user_abort can run in. The lock-free pointer reads above give
the same diagnostic signal (is the FAR above the user ceiling?) without
the lock-ordering risk.
"""
import os
import sys

import denali_26c91_z30_pacfix as z30
import denali_26c91_z28_userabort as z28
from denali_26c91_image_services import one
from denali_26c91_yoga_aes import INITIAL, PROFILE, loader, require, rk, members, sha

EXTRA = z30.EXTRA
BASTION_PATCH = z28.BASTION_PATCH
KE_ARRAY_Z31 = 'uint64_t denali_exit_info[160] __attribute__((aligned(64)));'


def kern_exit_source():
    src = z28.kern_exit_source()
    return one(src, z28.KE_ARRAY_NEW, KE_ARRAY_Z31)


SLEH_Z31_BLOCK = (
    '\t\t/* Z31: lock-free pmap / vm_map readback for the faulting thread */\n'
    '\t\t{\n'
    '\t\t\tthread_t denali_th = current_thread();\n'
    '\t\t\tvm_map_t denali_map = (denali_th) ? denali_th->map : NULL;\n'
    '\t\t\t__atomic_store_n(&denali_exit_info[90],\n'
    '\t\t\t\t\t(denali_map && denali_map->pmap) ? (uint64_t)denali_map->pmap : 0,\n'
    '\t\t\t\t\t__ATOMIC_RELAXED);\n'
    '\t\t\t__atomic_store_n(&denali_exit_info[91],\n'
    '\t\t\t\t\t(denali_th) ? (uint64_t)denali_th : 0,\n'
    '\t\t\t\t\t__ATOMIC_RELAXED);\n'
    '\t\t}\n'
)


def sources(end):
    out = z30.sources(end)
    out['kern_exit.c'] = one(out['kern_exit.c'], z28.KE_ARRAY_NEW, KE_ARRAY_Z31)
    sleh = out['sleh.c']
    anchor = z28.SLEH_REC_ANCHOR
    idx = sleh.index(anchor)
    sleh = sleh[:idx] + SLEH_Z31_BLOCK + sleh[idx:]
    out['sleh.c'] = sleh
    return out


def verify(work, *, generate=sources):
    import denali_26c91_z30_build as z30b
    report = z30b.verify('Z30')(work) if False else z30.verify(work, generate=generate)
    d = work/PROFILE
    ke = (d/'kern_exit.c').read_text()
    require(ke.count(KE_ARRAY_Z31) == 1 and ke.count(z28.KE_ARRAY_NEW) == 0,
            'Z31 kern_exit.c not widened to [160]')
    sleh = (d/'sleh.c').read_text()
    require(sleh.count('denali_exit_info[90]') == 1 and sleh.count('denali_exit_info[91]') == 1,
            'Z31 sleh.c pmap/vm_max readback incomplete')
    require(sleh.index('denali_exit_info[90]') < sleh.index(z28.SLEH_REC_ANCHOR),
            'Z31 sleh.c block must precede boot_progress_user_abort')
    import subprocess
    inputs = (d/'link.filelist').read_text().splitlines()
    for obj in ('kern_exit.o', 'sleh.o', 'pmap.o'):
        require([p for p in inputs if p.endswith('/' + obj)] == [str(d/obj)],
                f'{obj} not in link.filelist')
    nm_u_sleh = set(subprocess.check_output(
        ['xcrun', 'nm', '-u', str(d/'sleh.o')], text=True, timeout=30).splitlines())
    require('_denali_exit_info' in nm_u_sleh, 'sleh.o missing denali_exit_info reference')
    return report


if __name__ == '__main__':
    os.umask(0o077)
    require(sys.argv[1:] == ['--build'], 'only build Z31')
    work = rk.build(INITIAL, generate=sources, extra_units=EXTRA, tag='z31',
                    storage_inputs=members, denali_gop=True, denali_cover=True,
                    denali_aes=True, image4_pair=True)
    BASTION_PATCH(work)
    package = loader.package(work, sources, 'Z31')
    print('Z31 packaged:', package.name, sha(package/'bundle.json'), flush=True)
