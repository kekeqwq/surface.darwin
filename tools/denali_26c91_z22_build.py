"""Bind the Z22 39-bit user-pmap diagnostic package to verified 26C91 sources (no device access)."""
import json
import os
import sys

import adt
import denali_26c91_accelerator as accelerator
import denali_26c91_yoga_aes as yoga
import denali_26c91_z22_user39 as driver
import denali_26c91_recovery_update as updater
from denali_26c91_recovery_update import ROOT, require, sha, record

OUT = ROOT/'evidence/denali-26c91-z22-build.json'


def verify(version='Z22'):
    require(version == 'Z22', 'wrong build')
    tag, previous, receipt, pin, folder, bundle = updater.VERSIONS[version]
    package = updater.media.WORK/folder
    files = updater.validated(package, bundle, tag, updater.base(previous, receipt, pin))
    meta = json.loads((package/'bundle.json').read_bytes())
    work = ROOT/'build'/meta['kernel_folder']
    require(work.parent == ROOT/'build' and work.resolve(strict=True) == work and
            work.name.startswith(tag.lower()+'-kernel-'), 'unexpected build path')
    image, report = driver.loader.pinned(work, driver.sources, tag=tag)
    stem = 'EFI/UniXNU/Payloads/'+tag+'Kernel.macho'
    require(meta['kernel_report'] == sha(image.with_name('verified.json')) and
            files[stem] == report['sha256'] and
            report['bytes'] == driver.INITIAL and report['branches'] == 291, 'different Z22 kernel')
    old = json.loads(previous.read_bytes())
    tree = adt.decode((package/'overlay'/(stem+'.adt')).read_bytes())
    require('/defaults' in tree and {'system-volume-auth-blob', 'base-system-volume-auth-blob'} <=
            tree['/chosen/secure-boot-hashes'].keys(), 'missing firmware defaults or sealed roots')
    require(files[stem+'.trustcache'] ==
            old['files_sha256']['EFI/UniXNU/Payloads/Z21Kernel.macho.trustcache'] and
            old['args'] == driver.loader.arguments(tag), 'trust cache or boot arguments changed')
    d = work/driver.PROFILE
    provider = (d/'DenaliRecoveryDisk.cpp').read_text()
    cpu = (d/'ArmCpu.cpp').read_text()
    debug = (d/'debug.c').read_text()
    pmap = (d/'pmap.c').read_text()
    data = (d/'pmap_data.c').read_text()
    sleh = (d/'sleh.c').read_text()
    require('reportWriteProtection(bool *ro) override { *ro=true;' in provider and
            'if (buffer->getDirection()!=kIODirectionIn) return kIOReturnNotWritable;' in provider and
            cpu.count('submit(1,') == cpu.count('submit(1,2,') == 1 and
            'h.readable_geometry()' in cpu, 'expected read-only Samsung')
    require(debug.count('__builtin_ptrauth_strip(') == 3 and 'map_low' not in debug and
            'first_lr = (uintptr_t)__builtin_ptrauth_strip((void *)frame0[1], 0);' in debug and
            'uintptr_t lr = (uintptr_t)__builtin_ptrauth_strip((void *)fp[1], 0);' in debug and
            'if (lr >= map_base && lr < map_base + 0x9000000ULL)' in debug and
            'chain[count++] = lr - map_base;' in debug and
            debug.count('0xffffff8000000000ULL') == 2 and
            'first_fp, first_next, first_lr);' in debug and
            cpu.count('uintptr_t fp, uintptr_t next, uintptr_t lr) {') == 1 and
            'memcpy(line + 49, "MAX", 3);' in cpu and 'hex64(line + 53, max);' in cpu and
            'memcpy(line + 70, cond, 5);' in cpu and
            'memcpy(c1 + 27, "NEXT", 4);' in cpu and 'hex64(c1 + 52, (uint64_t)lr);' in cpu and
            'if (__atomic_load_n(&panic_drawn,__ATOMIC_ACQUIRE)) return;' in cpu,
            'missing Z21 PAC-strip diagnostics')
    require(pmap.startswith(driver.ATTR + driver.DENALI) and
            pmap.count('const struct page_table_attr pmap_pt_attr_4k_39 = {') == 1 and
            pmap.count('const struct page_table_attr * const denali_user_pt_attr = &pmap_pt_attr_4k_39;') == 1 and
            '.pta_va_valid_mask = ARM_PTE_REGION_MASK(DENALI_USER_T0SZ),' in pmap and
            'return 64 - DENALI_USER_T0SZ;' in pmap and
            'set_tcr((tcr & ~(TCR_T0SZ_MASK << TCR_T0SZ_SHIFT)) | DENALI_USER_TCR_MASK);' in pmap and
            data.startswith(driver.ATTR) and
            sleh.startswith('#define DENALI_USER_T0SZ 25\n') and
            'fault_addr_bitmask(64 - DENALI_USER_T0SZ, 54)' in sleh,
            'missing Z22 39-bit user address space')
    base = json.loads((d/'accelerator.json').read_bytes())
    # The shared declarations() helper still emits the Z11 software-only labels.
    base['software_keys_only'] = False
    base['device_key_emulation'] = 'selector-derived synthetic key (Yoga Slim 7x baseline)'
    base['nonce_selector'] = '0x8a4'
    base['block_modes'] = ['CBC', 'ECB', 'CTR (software key only)']
    return base | {
        'version': accelerator.abi.release.VERSION, 'tag': tag, 'kind': 'package verification only',
        'previous_usb_receipt_sha256': pin, 'bundle_sha256': bundle, 'kernel_sha256': report['sha256'],
        'kernel_bytes': report['bytes'], 'kernel_report_sha256': meta['kernel_report'],
        'closure': report['closure'], 'members': report['members'], 'missing': report['missing'],
        'stubbed': report['stubbed'], 'linked_branches': report['branches'],
        'trust_cache_unchanged': True, 'boot_arguments_unchanged': True,
        'defaults_node': True, 'root_authentication_blobs': 2, 'internal_writes_enabled': False,
        'hardware_test_performed_by_this_check': False, 'runtime_selftests_performed_by_this_check': False,
        'driver_recipe_sha256': sha(ROOT/'tools/denali_26c91_z22_user39.py'),
        'provider_source_sha256': sha(yoga.PROVIDER),
        'upstream_provider_sha256': sha(yoga.DRIVER/'NativeAES.cpp'),
        'self_test_fix_inherited_from': 'Z18',
        'panic_map_diagnostics': {
            'inherits': 'Z21',
            'z21_observed_va': '0x0000007BFC000000',
            'z21_observed_pmap': '0xfffffff6b5b6e9a8',
            'z21_observed_pmap_max': '0x0000004000000000',
            'z21_observed_chain': ['_Assert+0x0', '_pmap_enter_options_internal+0xA58',
                                   '_pmap_enter_options_addr+0x94', '_pmap_enter_options_check+0xE8',
                                   '_vm_fault_pmap_enter_with_object_lock+0x250', '_vm_fault_internal+0x2A9C',
                                   '_vm_fault$XNU_INTERNAL+0x48', '_handle_user_abort+0x138',
                                   '_sleh_synchronous+0x4E8', '_fleh_synchronous+0x18'],
            'display_only': True,
        },
        'user_address_space': {
            'kernel_t0sz_boot': 26, 'user_t0sz': 25, 'user_va_bits': 39,
            'user_max_address': '0x0000008000000000',
            'user_root_level': 1, 'user_root_entries_per_page': 512,
            'kernel_pmap_unchanged': True, 'ttbr1_t1sz_boot': 26,
            'user_ttbr0_walk_geometry': '4 KiB granule, L1->L3, 39-bit VA (T0SZ 25)',
            'selection': 'pmap_get_pt_attr(pmap) picks denali_user_pt_attr for non-kernel pmaps '
                         'via DENALI_PER_PMAP_ATTR (pmap.c, pmap_data.c only)',
            'tcr_switch': 'pmap_switch_user_ttb updates TCR_EL1.T0SZ 26->25 before loading a user TTBR0 '
                          'and flushes the local TLB',
            'sleh_poison_mask': 'fault_addr_bitmask(64 - 25, 54)',
            'xzone_window_covered': '455-512 GiB (0x71C0000000-0x8000000000)',
            'evidence': 'evidence/denali-26c91-z21-live.json',
        },
        'yoga_baseline': {
            'repository': 'https://github.com/sqlsec/Snapdragon-Hackintosh',
            'commit': '4ac64ecb6275aeca0fb3bb65794f5ee7889ba305',
            'files': ['tools/stage1-kc/native-aes/X1ESoftwareAES.cpp',
                      'tools/stage1-kc/native-aes/X1EBlockModes.hpp'],
        }}


if __name__ == '__main__':
    os.umask(0o077)
    require(sys.argv[1:] == ['--record'], 'only record a verified package')
    record(OUT, verify())
