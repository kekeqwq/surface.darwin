"""Bind the Z24 exec-errno / non-trapping teardown package to verified 26C91 sources (no device access)."""
import json
import os
import sys

import adt
import denali_26c91_accelerator as accelerator
import denali_26c91_yoga_aes as yoga
import denali_26c91_z24_execfail as driver
import denali_26c91_recovery_update as updater
from denali_26c91_recovery_update import ROOT, require, sha, record

OUT = ROOT/'evidence/denali-26c91-z24-build.json'


def verify(version='Z24'):
    require(version == 'Z24', 'wrong build')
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
            report['bytes'] == driver.INITIAL and report['branches'] == 291, 'different Z24 kernel')
    old = json.loads(previous.read_bytes())
    tree = adt.decode((package/'overlay'/(stem+'.adt')).read_bytes())
    require('/defaults' in tree and {'system-volume-auth-blob', 'base-system-volume-auth-blob'} <=
            tree['/chosen/secure-boot-hashes'].keys(), 'missing firmware defaults or sealed roots')
    require(files[stem+'.trustcache'] ==
            old['files_sha256']['EFI/UniXNU/Payloads/Z23Kernel.macho.trustcache'] and
            old['args'] == driver.loader.arguments(tag), 'trust cache or boot arguments changed')
    d = work/driver.PROFILE
    provider = (d/'DenaliRecoveryDisk.cpp').read_text()
    cpu = (d/'ArmCpu.cpp').read_text()
    debug = (d/'debug.c').read_text()
    pmap = (d/'pmap.c').read_text()
    data = (d/'pmap_data.c').read_text()
    sleh = (d/'sleh.c').read_text()
    launch = (d/'kern_exec.c').read_text()
    kobject = (d/'ipc_kobject.c').read_text()
    require('reportWriteProtection(bool *ro) override { *ro=true;' in provider and
            'if (buffer->getDirection()!=kIODirectionIn) return kIOReturnNotWritable;' in provider and
            cpu.count('submit(1,') == cpu.count('submit(1,2,') == 1 and
            'h.readable_geometry()' in cpu, 'expected read-only Samsung')
    require(pmap.startswith(driver.previous.previous.ATTR + driver.previous.previous.DENALI) and
            pmap.count('const struct page_table_attr pmap_pt_attr_4k_39 = {') == 1 and
            '.pta_va_valid_mask = ARM_PTE_REGION_MASK(DENALI_USER_T0SZ),' in pmap and
            'return 64 - DENALI_USER_T0SZ;' in pmap and
            'set_tcr((tcr & ~(TCR_T0SZ_MASK << TCR_T0SZ_SHIFT)) | DENALI_USER_TCR_MASK);' in pmap and
            data.startswith(driver.previous.previous.ATTR) and
            sleh.startswith('#define DENALI_USER_T0SZ 25\n') and
            'fault_addr_bitmask(64 - DENALI_USER_T0SZ, 54)' in sleh and
            'denali_fault_state((const uint64_t *)state);' in sleh,
            'missing Z22 39-bit user address space')
    require(cpu.count('extern "C" void denali_fault_state(const uint64_t *s)') == 2 and
            'char r2[80]=" PAC  PORT          TYPE          IOB           KOBJ";' in cpu and
            'char r3[80]=" PAC  X17           X8            SCTL          CPSR";' in cpu and
            'char r5[80]=" PAC  KHI           IOLP          X1            STG";' in cpu and
            'char r6[80]=" PAC  SP            FP            X10           X3";' in cpu and
            'if ((info>>28)==6) return "EXEC FAIL ERRNO";' in cpu and
            'char r14[80]=" PAC  PHI           PLO           SLH           SLL";' in cpu and
            'const uint64_t sl=(uint64_t)__builtin_ptrauth_strip((void *)x16,2);' in cpu and
            'hex(r14+11,unsigned(x0>>32));' in cpu and 'hex(r14+25,unsigned(x0));' in cpu and
            'hex(r14+39,unsigned(sl>>32));' in cpu and 'hex(r14+53,unsigned(sl));' in cpu and
            'render(base+14*width*4*rows,r14,false);' in cpu, 'missing Z24 panel rows')
    require(launch.count('denali_exec_stage(0x60000000U | ((unsigned)error & 65535U));') == 1 and
            'exit_with_error:\n\t{\n\t\textern void denali_exec_stage(unsigned);' in launch and
            launch.index('denali_exec_stage(0x60000000U | ((unsigned)error & 65535U));', launch.index('exit_with_error:\n\t{\n')) <
            launch.index('\tif (new_task != NULL && task_is_exec_copy(new_task)) {\n\t\ttask_terminate_internal(new_task);', launch.index('exit_with_error:\n\t{\n')) and
            launch.count('denali_exec_stage(0x10000000U | attempt);') == 1 and
            launch.count('denali_exec_stage(0x20000000U | attempt | ((unsigned)error & 65535U));') == 1,
            'missing Z24 exec errno record')
    require(kobject.count('denali_ip_label_soft(ipc_port_t port)') == 1 and
            kobject.count('denali_kobject_get_raw_soft(ipc_port_t port)') == 1 and
            'return (uintptr_t)__builtin_ptrauth_strip((void *)p, 2);' in kobject and
            'return p >= 0xffffffc000000000ULL && p < 0xffffffffffffffffULL;' in kobject and
            'label.iol_pointer = NULL;\n\t\tio_label_init(&port->ip_object, label);' in kobject and
            kobject.count('ip_label_get(port)') == 0 and kobject.count('ip_label_get(port, type)') == 0 and
            kobject.count('ip_label_put(port, &label);') == 0 and
            'ipc_object_label_t label = denali_ip_label_soft(port);\n\tipc_kobject_t kobject;\n\n\tif (label.io_type != type) {\n\t\treturn IKO_NULL;' in kobject and
            'port->ip_object.io_label_lock = false;\n\tipc_port_destroy(port);' in kobject,
            'missing Z24 non-trapping kobject teardown')
    inputs = (d/'link.filelist').read_text().splitlines()
    require([p for p in inputs if p.endswith('/ipc_kobject.o')] == [str(d/'ipc_kobject.o')] and
            (d/'ipc_kobject.o').is_file(), 'ipc_kobject not recompiled')
    require('denali_panic_line(panic_caller, (uintptr_t)panic_format_str, matched, status);' in debug,
            'missing Z23 panic diagnostics')
    base = json.loads((d/'accelerator.json').read_bytes())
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
        'driver_recipe_sha256': sha(ROOT/'tools/denali_26c91_z24_execfail.py'),
        'provider_source_sha256': sha(yoga.PROVIDER),
        'upstream_provider_sha256': sha(yoga.DRIVER/'NativeAES.cpp'),
        'self_test_fix_inherited_from': 'Z18',
        'exec_failure_diagnostics': {
            'inherits': 'Z23',
            'z23_observed_fault': {
                'pc': '_ipc_kobject_disable_locked+0x38', 'lr': '_ipc_kobject_disable_locked+0x10C',
                'esr': '0x72000002', 'instruction': 'autda x16, x17 (inlined io_label_get(port))',
                'signed_pointer': 'port->ip_object.iol_pointer (port+0x08)',
                'port_low32': '0x742EEF60', 'kotype': '0x11 IKOT_TASK_CONTROL',
                'io_bits': '0x00010211', 'io_state': 'IO_STATE_IN_SPACE_IMMOVABLE',
                'discriminator_low32': '0x742EEF60', 'salt_x8': '0x000063CE',
                'stored_iol_pointer_raw': '0x0012C54000000000',
                'chain': ['_ipc_kobject_disable_locked+0x38', '_ipc_kobject_disable_locked+0x10C',
                          '_ipc_kobject_disable+0x28', '_ipc_task_disable+0x58',
                          '_task_terminate_internal+0xF0', '___mac_execve+0x31C',
                          '_load_init_program_at_path+0x15C', '_load_init_program+0x1C4',
                          '_bsdinit_task+0x94'],
                'evidence': 'evidence/denali-26c91-z23-live.json',
            },
            'exec_errno_record': 'denali_exec_stage(0x60000000 | (error & 0xFFFF)) at exit_with_error before task_terminate_internal',
            'exec_errno_label': 'EXEC FAIL ERRNO',
            'teardown': 'ipc_kobject.c recompiled: xpacd strip instead of autda; non-canonical label pointer repaired '
                        'in place to a freshly signed NULL label; non-canonical ip_kobject yields IKO_NULL',
            'extra_panel_row': 'row14 PAC PHI (x0>>32) / PLO (x0 low 32) / SLH,SLL (PAC-stripped stored label pointer)',
            'display_and_teardown_only': True,
        },
        'user_address_space': {
            'kernel_t0sz_boot': 26, 'user_t0sz': 25, 'user_va_bits': 39,
            'user_max_address': '0x0000008000000000',
            'user_root_level': 1, 'user_root_entries_per_page': 512,
            'kernel_pmap_unchanged': True, 'ttbr1_t1sz_boot': 26,
            'evidence': 'evidence/denali-26c91-z22-live.json',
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
