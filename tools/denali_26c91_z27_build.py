"""Bind the Z27 PID 1 exit-reason capture package to verified 26C91 sources (no device access)."""
import json
import mmap
import os
import struct
import subprocess
import sys

import adt
import denali_26c91_accelerator as accelerator
import denali_26c91_yoga_aes as yoga
import denali_26c91_z27_exitreason as driver
import denali_26c91_recovery_update as updater
from denali_26c91_recovery_update import ROOT, require, sha, record

OUT = ROOT/'evidence/denali-26c91-z27-build.json'


def verify(version='Z27'):
    require(version == 'Z27', 'wrong build')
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
            report['bytes'] == driver.INITIAL and report['branches'] == 291, 'different Z27 kernel')
    old = json.loads(previous.read_bytes())
    tree = adt.decode((package/'overlay'/(stem+'.adt')).read_bytes())
    require('/defaults' in tree and {'system-volume-auth-blob', 'base-system-volume-auth-blob'} <=
            tree['/chosen/secure-boot-hashes'].keys(), 'missing firmware defaults or sealed roots')
    require(files[stem+'.trustcache'] ==
            old['files_sha256']['EFI/UniXNU/Payloads/Z26Kernel.macho.trustcache'] and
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
    stack = (d/'stack.c').read_text()
    ke = (d/'kern_exit.c').read_text()
    require('reportWriteProtection(bool *ro) override { *ro=true;' in provider and
            'if (buffer->getDirection()!=kIODirectionIn) return kIOReturnNotWritable;' in provider and
            cpu.count('submit(1,') == cpu.count('submit(1,2,') == 1 and
            'h.readable_geometry()' in cpu, 'expected read-only Samsung')
    z22 = driver
    while not hasattr(z22, 'ATTR'):
        z22 = z22.previous
    require(z22.__name__ == 'denali_26c91_z22_user39', 'unexpected Z22 chain module')
    require(pmap.startswith(z22.ATTR + z22.DENALI) and
            pmap.count('const struct page_table_attr pmap_pt_attr_4k_39 = {') == 1 and
            '.pta_va_valid_mask = ARM_PTE_REGION_MASK(DENALI_USER_T0SZ),' in pmap and
            'return 64 - DENALI_USER_T0SZ;' in pmap and
            'set_tcr((tcr & ~(TCR_T0SZ_MASK << TCR_T0SZ_SHIFT)) | DENALI_USER_TCR_MASK);' in pmap and
            data.startswith(z22.ATTR) and
            sleh.startswith('#define DENALI_USER_T0SZ 25\n') and
            'fault_addr_bitmask(64 - DENALI_USER_T0SZ, 54)' in sleh and
            'denali_fault_state((const uint64_t *)state);' in sleh,
            'missing Z22 39-bit user address space')
    require(cpu.count('extern "C" void denali_fault_state(const uint64_t *s)') == 2 and
            'if ((info>>28)==6) return "EXEC FAIL ERRNO";' in cpu,
            'missing Z23/Z24 fault panel')
    require(launch.count('denali_exec_stage(0x60000000U | ((unsigned)error & 65535U));') == 1 and
            launch.count('denali_exec_stage(0x10000000U | attempt);') == 1 and
            launch.count('denali_exec_stage(0x20000000U | attempt | ((unsigned)error & 65535U));') == 1 and
            kobject.count('denali_ip_label_soft(ipc_port_t port)') == 1 and
            kobject.count('denali_kobject_get_raw_soft(ipc_port_t port)') == 1 and
            kobject.count('ip_label_get(port)') == 0 and kobject.count('ip_label_put(port, &label);') == 0,
            'missing Z24 exec errno / non-trapping teardown')
    require(stack.count('denali_stack_ok_base(vm_offset_t stack)') == 1 and
            'vm_offset_t next = (vm_offset_t)__builtin_ptrauth_strip((void *)raw, 2);' in stack and
            stack.count('ptrauth_auth_data') == 0 and
            'uint64_t denali_bastion_diag[8] __attribute__((aligned(64)));' in stack,
            'missing Z25 stack cache or Z26 bastion globals')
    bsn = driver.previous.BSN_TEMPLATE
    stk_bad = driver.previous.previous.STK_BAD
    stk_sum = driver.previous.previous.STK_SUMMARY
    require(cpu.count('char r14b[80]="' + bsn + '";') == 1 and
            'char state[80]="' + stk_sum + '";' in cpu and
            'char r14s[80]="' + stk_bad + '";' in cpu, 'missing Z25/Z26 panel rows')
    require(ke.count('uint64_t denali_exit_info[64] __attribute__((aligned(64)));') == 1 and
            ke.count(driver.EXIT_MAGIC_C) == 1 and
            ke.count('denali_exit_info[56] = denali_nm0;') == 1 and
            ke.count('denali_exit_info[57] = denali_nm1;') == 1 and
            ke.count('__atomic_store_n(&denali_exit_info[0], ' + driver.EXIT_MAGIC_C + ', __ATOMIC_RELEASE);') == 1 and
            ke.count('p->p_exit_reason->osr_namespace') >= 2 and
            'p->p_exit_reason ? (uint64_t)p->p_exit_reason->osr_code : 0' in ke,
            'missing Z27 kern_exit capture code')
    require(cpu.count('extern "C" uint64_t denali_exit_info[64];') == 1 and
            cpu.count('static bool denali_exit_rows(uintptr_t base)') == 1 and
            cpu.count('denali_exit_rows(base)') == 2 and
            cpu.count('if (denali_exit_rows(base)) return;') == 1 and
            cpu.count('char r2[80]="      NS            CLO           CHI           CSF";') == 1 and
            cpu.count('char r7[80]="      RV            GST           ERP           LEN";') == 1,
            'missing Z27 protected exit rows')
    inputs = (d/'link.filelist').read_text().splitlines()
    require([p for p in inputs if p.endswith('/stack.o')] == [str(d/'stack.o')] and
            [p for p in inputs if p.endswith('/ipc_kobject.o')] == [str(d/'ipc_kobject.o')] and
            [p for p in inputs if p.endswith('/kern_exit.o')] == [str(d/'kern_exit.o')] and
            (d/'kern_exit.o').is_file(), 'kern_exit/stack/ipc_kobject object link check failed')
    syms = set(subprocess.check_output(
        ['xcrun', 'nm', '-gUj', d/'mach.development.bcm2837'], text=True, timeout=30).splitlines())
    require({'_denali_exit_info', '_denali_bastion_diag', '_denali_stack_bad_head', '_denali_fault_state',
             '_denali_exec_stage'} <= syms, 'missing Z27 symbols')
    kernel = work/(driver.PROFILE + '-fileset')/'kernel.macho'
    func_va, bst_va, diag_va, segs, packed = driver.previous.expected_patch(kernel)
    fo = driver.previous.va_to_fileoff(segs, func_va + 0x20)
    with kernel.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as buf:
        require(buf.find((bsn + '\0').encode()) >= 0 and
                buf.find((stk_bad + '\0').encode()) >= 0 and
                buf.find((stk_sum + '\0').encode()) >= 0 and
                buf.find(b'EXEC FAIL ERRNO\0') >= 0 and
                buf.find(b'      NS            CLO           CHI           CSF\0') >= 0 and
                buf.find(b'      RV            GST           ERP           LEN\0') >= 0 and
                all(buf.find((' DESC%d\0' % i).encode()) >= 0 for i in range(1, 7)),
                'Z27 panel strings missing from kernel')
        require(buf[fo:fo+len(packed)] == packed, 'Z26/Z27 bastion binary patch not present in kernel.macho')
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
        'driver_recipe_sha256': sha(ROOT/'tools/denali_26c91_z27_exitreason.py'),
        'provider_source_sha256': sha(yoga.PROVIDER),
        'upstream_provider_sha256': sha(yoga.DRIVER/'NativeAES.cpp'),
        'self_test_fix_inherited_from': 'Z18',
        'exit_reason_capture': {
            'inherits_from': 'Z26 (Bastion non-trapping post-link patch + Z25 stack self-healing)',
            'z26_live_evidence': 'evidence/denali-26c91-z26-live.json',
            'z26_observed_panic': {
                'call_return_offset': '0x052F1960', 'call_return_symbol': '_proc_prepareexit.cold.2',
                'format_offset': '0x00280751',
                'format': '%s %s -- exit reason namespace %d subcode 0x%llx description: %.800s',
                'branch': 'p->p_exit_reason != OS_REASON_NULL',
                'last_bsd': '0x004A0000 (mprotect(74) err=0, not BSD exit(1))',
            },
            'source_unit': ('kern_exit', 'kern_exit.c', 'bsd/kern'),
            'global_array': 'uint64_t denali_exit_info[64] aligned(64), symbol _denali_exit_info',
            'magic_hex': f'0x{driver.EXIT_MAGIC:016X}',
            'slots': {
                '0': 'magic (release store last)',
                '1': 'osr_namespace (uint32)',
                '2': 'osr_code (full 64-bit subcode)',
                '3': 'rv raw (uint32)',
                '4': 'proc_getcsflags(p) (bit 0x01000000 = CS_KILLED)',
                '5': '(WEXITSTATUS(rv)<<16) | (WTERMSIG(rv)&0xff)',
                '6': 'p->p_exit_reason pointer VA',
                '7': 'description byte length (0..384)',
                '8..55': 'first 384 bytes of exit_reason description string',
                '56..57': 'p->p_name ASCII (16 bytes)',
                '58': 'proc_getpid(p)',
                '59': 'initproc_spawned',
            },
            'cross_module_bl_added': 0,
            'linked_branches': report['branches'],
            'panel_rows_rendered': {
                '2': 'NS (11), CDLO (25), CDHI (39), CSF (53) + 8-char uppercase proc name at 62',
                '3..6': 'DESC1..DESC4: 64 uppercase glyph-safe chars each (desc bytes 0..255)',
                '7': 'RV (11), GST (25, sigst), ERP (39, exit_reason ptr lo32), LEN (53) + proc name at 62',
                '8..12': 'unchanged log_rows (PID1, EXEC/CALLS, SVC/OTHER EC/PID1 BSD, LAST ERR/REGION, QUERY)',
                '13..14': 'DESC5..DESC6: desc bytes 256..383 (total 384 chars across DESC1-DESC6)',
            },
            'anti_overwrite': [
                'denali_panic_line calls denali_exit_rows(base) after log_rows(base)',
                'denali_fault_state calls denali_exit_rows(base) first and returns immediately when true',
                'denali_panic_map returns immediately when exit magic is set',
                'draw() and denali_abort_line retain panic_drawn guard so rows 0-1 stay frozen',
            ],
        },
        'bastion_patch_inherited_from': 'Z26',
        'bastion_patch_symbol_va': f'0x{func_va:016x}',
        'stack_cache_hardening_inherited_from': 'Z25',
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
