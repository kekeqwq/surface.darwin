"""Z22: give user pmaps the 39-bit address space macOS userspace expects (T0SZ 25).

Z21 showed on Surface:
  MAP VA 0000007BFC000000 PMAP FFFFFFF6B5B6E9A8 U MAX 0000004000000000 HIGH
  CHAIN 05286664 04B7BFAC 04B7D4F0 04A7DDA4 04A80018 04A82BFC 04A84030 04B9D424
  CHAIN2 052C6C7C 04B9C874
The chain is an ordinary EL0 synchronous data abort handled through vm_fault:
_fleh_synchronous -> _sleh_synchronous -> _handle_user_abort -> _vm_fault ->
_vm_fault_internal -> _vm_fault_pmap_enter_with_object_lock ->
_pmap_enter_options_check -> _pmap_enter_options_addr -> _pmap_enter_options_internal.
The faulting VA 0x7BFC000000 (about 496 GiB) lies in 455-512 GiB, where libmalloc's
xzone maps its 24 GiB range groups with VM_FLAGS_FIXED. The vm_map accepts it
(MACH_VM_MAX_ADDRESS is 0x7FFFFE000000 for macOS), but this kernel is built with
4 KiB pages and __ARM64_PMAP_SUBPAGE_L1__, so T0SZ_BOOT is 26: pmap_user_va_size()
gives 1 << 38 = 256 GiB (0x4000000000) and pmap_enter rejects the fault as HIGH.
Apple's 16 KiB macOS kernel uses T0SZ_BOOT 25 (39 bits, 512 GiB), the same 512 GiB
bound the vm_map layout comment (1ull << ARM_16K_TT_L1_SHIFT) draws.

Z22 changes only pmap.c, pmap_data.c, pmap_pt_geometry.h and the PAC poison mask
in sleh.c:
  * pmap_pt_attr_4k stays the kernel table (38-bit mask, root L1) through
    native_pt_attr, which every object compiled earlier still sees;
  * pmap_pt_attr_4k_39 is the 39-bit user table (root L1, va mask 0x7fffffffff)
    and denali_user_pt_attr points at it; pmap.c and pmap_data.c are rebuilt
    with DENALI_PER_PMAP_ATTR so pmap_get_pt_attr() picks the user table for every
    pmap except kernel_pmap;
  * pmap_user_va_bits() returns 39 for user pmaps, so pmap->max = 0x8000000000;
  * pmap_switch_user_ttb() switches TCR_EL1.T0SZ from 26 to 25 once, when the
    first user pmap becomes active, and flushes the local TLB for the new regime.
    kernel_pmap does not restore 26: its TTBR0 is cleared and TTBR1 (T1SZ 26) is
    untouched;
  * the FPAC2 poison mask in sleh.c uses the 39-bit user VA width.
No driver, I/O, read-only Samsung policy or boot argument changes.
"""
import mmap
import os
import subprocess
import sys

import denali_26c91_z21_strip as previous
from denali_26c91_z19_map import MAP_FORMAT
from denali_26c91_accelerator import EXTRA as BASE_EXTRA
from denali_26c91_image_services import one
from denali_26c91_native import field
from denali_26c91_yoga_aes import INITIAL, PROFILE, loader, require, rk, members, sha

XNU = field.TREE/'.cache/xnu-work'
OBJ = field.OBJ/'osfmk'/'DEVELOPMENT'
EXTRA = tuple(BASE_EXTRA) + (('pmap', 'pmap.c', OBJ), ('pmap_data', 'pmap_data.c', OBJ))
HEADER = XNU/'osfmk/arm/pmap/pmap_pt_geometry.h'
HEADER_SHA = 'd9b535c2b00149fb27ee1f24066004583ec67439ae7236317fcac3d9b531f5db'
PMAP_SHA = '66732ced0a1a2b4281ae0848def957ce51fc988441a4a4532df195ee1d1be9b3'
DATA_SHA = 'aabf378bb1c2e8bd73a46443397422e50e5b1687aaf71ab8b501d710b5f5717d'
ATTR = '#define DENALI_PER_PMAP_ATTR 1\n'
DENALI = ('#define DENALI_USER_T0SZ 25ULL\n'
          '#define DENALI_USER_TCR_MASK (DENALI_USER_T0SZ << TCR_T0SZ_SHIFT)\n')
USER_T0SZ = 25

OLD_TAIL = ('\t.pta_va_valid_mask = ARM_PTE_T0_REGION_MASK(TCR_EL1_4KB),\n};\n')
NEW_TAIL = '''\t.pta_va_valid_mask = ARM_PTE_T0_REGION_MASK(TCR_EL1_4KB),
};

/*
 * Z22: the user address space. macOS userspace expects 39 bits (T0SZ 25, 512 GiB): libmalloc's xzone maps its
 * 24 GiB range groups at 455-512 GiB. This kernel boots with 4 KiB pages and T0SZ_BOOT 26 (38 bits), so user
 * pmaps get this table instead of the kernel's: same 4 KiB levels and root level (L1), valid VA mask 39 bits,
 * which makes the root table 512 entries (one page). pmap.c and pmap_data.c select it per pmap.
 */
const struct page_table_attr pmap_pt_attr_4k_39 = {
	.pta_level_info = pmap_table_level_info_4k,
	.pta_root_level = (T0SZ_BOOT - 16) / 9,
#if __ARM_MIXED_PAGE_SIZE__
	.pta_commpage_level = PMAP_TT_L2_LEVEL,
#else /* __ARM_MIXED_PAGE_SIZE__ */
#if __ARM_16K_PG__
	.pta_commpage_level = PMAP_TT_L2_LEVEL,
#else /* __ARM_16K_PG__ */
	.pta_commpage_level = PMAP_TT_L1_LEVEL,
#endif /* __ARM_16K_PG__ */
#endif /* __ARM_MIXED_PAGE_SIZE__ */
	.pta_max_level  = PMAP_TT_L3_LEVEL,
	.pta_ops = &native_pt_ops,
	.ap_ro = ARM_PTE_AP(AP_RORO),
	.ap_rw = ARM_PTE_AP(AP_RWRW),
	.ap_rona = ARM_PTE_AP(AP_RONA),
	.ap_rwna = ARM_PTE_AP(AP_RWNA),
	.ap_xn = ARM_PTE_PNX | ARM_PTE_NX,
	.ap_x = ARM_PTE_PNX,
#if __ARM_MIXED_PAGE_SIZE__
	.pta_tcr_value  = TCR_EL1_4KB,
#endif /* __ARM_MIXED_PAGE_SIZE__ */
	.pta_page_size  = 4096,
	.pta_pagezero_size = 4096,
	.pta_page_shift = 12,
	.pta_va_valid_mask = ARM_PTE_REGION_MASK(DENALI_USER_T0SZ),
};
const struct page_table_attr * const denali_user_pt_attr = &pmap_pt_attr_4k_39;
'''
OLD_BITS = ('uint32_t\npmap_user_va_bits(pmap_t pmap __unused)\n{\n'
            '#if __ARM_MIXED_PAGE_SIZE__\n'
            '\tuint64_t tcr_value = pmap_get_pt_attr(pmap)->pta_tcr_value;\n'
            '\treturn 64 - ((tcr_value >> TCR_T0SZ_SHIFT) & TCR_TSZ_MASK);\n'
            '#else\n'
            '\treturn 64 - T0SZ_BOOT;\n'
            '#endif\n}')
NEW_BITS = ('uint32_t\npmap_user_va_bits(pmap_t pmap __unused)\n{\n'
            '#if __ARM_MIXED_PAGE_SIZE__\n'
            '\tuint64_t tcr_value = pmap_get_pt_attr(pmap)->pta_tcr_value;\n'
            '\treturn 64 - ((tcr_value >> TCR_T0SZ_SHIFT) & TCR_TSZ_MASK);\n'
            '#else\n'
            '\t/* Z22: user pmaps use the 39-bit layout (T0SZ 25); kernel_pmap keeps T0SZ_BOOT. */\n'
            '\tif (pmap != kernel_pmap) {\n'
            '\t\treturn 64 - DENALI_USER_T0SZ;\n'
            '\t}\n'
            '\treturn 64 - T0SZ_BOOT;\n'
            '#endif\n}')
OLD_TCR = ('#if __ARM_MIXED_PAGE_SIZE__\n'
           '\tif ((pmap != kernel_pmap) && (pmap_get_pt_attr(pmap)->pta_tcr_value != get_tcr())) {\n'
           '\t\tset_tcr(pmap_get_pt_attr(pmap)->pta_tcr_value);\n'
           '\t}\n'
           '#endif /* __ARM_MIXED_PAGE_SIZE__ */\n')
NEW_TCR = OLD_TCR + '''
#if !__ARM_MIXED_PAGE_SIZE__ && !__ARM_16K_PG__
	/*
	 * Z22: switch TTBR0's translation regime from the boot identity map's 38 bits (T0SZ_BOOT 26) to the
	 * 39-bit user address space (T0SZ 25) when the first user pmap becomes active, and flush the local TLB
	 * for the new regime. kernel_pmap does not restore 26: its TTBR0 is cleared and TTBR1 (T1SZ 26) is
	 * unchanged.
	 */
	if (pmap != kernel_pmap) {
		const uint64_t tcr = get_tcr();
		if (((tcr >> TCR_T0SZ_SHIFT) & TCR_T0SZ_MASK) != DENALI_USER_T0SZ) {
			set_tcr((tcr & ~(TCR_T0SZ_MASK << TCR_T0SZ_SHIFT)) | DENALI_USER_TCR_MASK);
			flush_core_tlb_async();
			sync_tlb_flush_local();
		}
	}
#endif /* !__ARM_MIXED_PAGE_SIZE__ && !__ARM_16K_PG__ */
'''
OLD_PAC = '\t\tuint64_t mask = fault_addr_bitmask(64 - T0SZ_BOOT, 54);'
NEW_PAC = '\t\t/* Z22: user VAs are 39 bits wide (T0SZ 25), not T0SZ_BOOT\'s 38. */\n' \
          '\t\tuint64_t mask = fault_addr_bitmask(64 - DENALI_USER_T0SZ, 54);'


def sources(end):
    out = previous.sources(end)
    pmap = (XNU/'osfmk/arm/pmap/pmap.c').read_text()
    require(sha(XNU/'osfmk/arm/pmap/pmap.c') == PMAP_SHA and
            sha(XNU/'osfmk/arm/pmap/pmap_data.c') == DATA_SHA, 'changed pmap sources')
    pmap = one(pmap, OLD_TAIL, NEW_TAIL)
    pmap = one(pmap, OLD_BITS, NEW_BITS)
    pmap = one(pmap, OLD_TCR, NEW_TCR)
    out['pmap.c'] = ATTR + DENALI + pmap
    out['pmap_data.c'] = ATTR + (XNU/'osfmk/arm/pmap/pmap_data.c').read_text()
    out['sleh.c'] = '#define DENALI_USER_T0SZ 25\n' + one(out['sleh.c'], OLD_PAC, NEW_PAC)
    return out


def verify(work, *, generate=sources):
    report = previous.verify(work, generate=generate)
    require(sha(HEADER) == HEADER_SHA, 'pmap geometry header not patched')
    header = HEADER.read_text()
    require('#ifdef DENALI_PER_PMAP_ATTR' in header and
            '#define pmap_get_pt_attr(pmap) (((pmap) == kernel_pmap) ? native_pt_attr : denali_user_pt_attr)' in header,
            'missing per-pmap attribute selection')
    d = work/PROFILE
    pmap = (d/'pmap.c').read_text()
    data = (d/'pmap_data.c').read_text()
    sleh = (d/'sleh.c').read_text()
    require(pmap.startswith(ATTR + DENALI) and
            pmap.count('const struct page_table_attr pmap_pt_attr_4k_39 = {') == 1 and
            pmap.count('const struct page_table_attr * const denali_user_pt_attr = &pmap_pt_attr_4k_39;') == 1 and
            pmap.count('.pta_va_valid_mask = ARM_PTE_REGION_MASK(DENALI_USER_T0SZ),') == 1 and
            pmap.count('\t.pta_va_valid_mask = ARM_PTE_T0_REGION_MASK(TCR_EL1_4KB),\n};\n') == 1 and
            'if (pmap != kernel_pmap) {\n\t\treturn 64 - DENALI_USER_T0SZ;\n\t}' in pmap and
            'set_tcr((tcr & ~(TCR_T0SZ_MASK << TCR_T0SZ_SHIFT)) | DENALI_USER_TCR_MASK);' in pmap and
            pmap.count('flush_core_tlb_async();\n\t\t\tsync_tlb_flush_local();') == 1 and
            data.startswith(ATTR) and
            sleh.startswith('#define DENALI_USER_T0SZ 25\n') and
            'fault_addr_bitmask(64 - DENALI_USER_T0SZ, 54)' in sleh and
            'fault_addr_bitmask(64 - T0SZ_BOOT, 54)' not in sleh, 'missing Z22 39-bit user address space')
    syms = set(subprocess.check_output(
        ['xcrun', 'nm', '-gUj', d/'mach.development.bcm2837'], text=True, timeout=30).splitlines())
    require('_denali_user_pt_attr' in syms and '_pmap_pt_attr_4k_39' in syms, 'missing 39-bit user pt_attr symbols')
    kernel = work/(PROFILE + '-fileset')/'kernel.macho'
    with kernel.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as buf:
        require(buf.find((0x8000000000).to_bytes(8, 'little')) >= 0 and
                buf.find((0x4000000000).to_bytes(8, 'little')) >= 0 and
                buf.find(MAP_FORMAT + b'\0') >= 0, 'kernel tables moved')
    return report


if __name__ == '__main__':
    os.umask(0o077)
    require(sys.argv[1:] == ['--build'], 'only build Z22')
    import denali_26c91_z22_user39 as driver
    work = rk.build(INITIAL, generate=driver.sources, extra_units=driver.EXTRA, tag='z22', storage_inputs=members,
                    denali_gop=True, denali_cover=True, denali_aes=True, image4_pair=True)
    loader.package(work, driver.sources, 'Z22')
