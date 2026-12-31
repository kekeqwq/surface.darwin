"""Bind the Z26 non-trapping bastion lookup package to verified 26C91 sources (no device access)."""
import json
import mmap
import os
import struct
import subprocess
import sys

import adt
import denali_26c91_accelerator as accelerator
import denali_26c91_yoga_aes as yoga
import denali_26c91_z26_bastion as driver
import denali_26c91_recovery_update as updater
from denali_26c91_recovery_update import ROOT, require, sha, record

OUT = ROOT/'evidence/denali-26c91-z26-build.json'


def verify(version='Z26'):
    require(version == 'Z26', 'wrong build')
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
            report['bytes'] == driver.INITIAL and report['branches'] == 291, 'different Z26 kernel')
    old = json.loads(previous.read_bytes())
    tree = adt.decode((package/'overlay'/(stem+'.adt')).read_bytes())
    require('/defaults' in tree and {'system-volume-auth-blob', 'base-system-volume-auth-blob'} <=
            tree['/chosen/secure-boot-hashes'].keys(), 'missing firmware defaults or sealed roots')
    require(files[stem+'.trustcache'] ==
            old['files_sha256']['EFI/UniXNU/Payloads/Z25Kernel.macho.trustcache'] and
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
    require('reportWriteProtection(bool *ro) override { *ro=true;' in provider and
            'if (buffer->getDirection()!=kIODirectionIn) return kIOReturnNotWritable;' in provider and
            cpu.count('submit(1,') == cpu.count('submit(1,2,') == 1 and
            'h.readable_geometry()' in cpu, 'expected read-only Samsung')
    z22 = driver.previous.previous.previous.previous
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
            stack.count('denali_stack_reject(') == 8 and
            stack.count('denali_stack_resets++;') == 6 and
            stack.count('denali_stack_ok++;') == 2 and
            'uint64_t denali_bastion_diag[8] __attribute__((aligned(64)));' in stack and
            stack.count('denali_bastion_diag') == 1,
            'missing Z25 stack cache or Z26 bastion globals')
    require(cpu.count('extern uint64_t denali_stack_bad_head, denali_stack_bad_next;') == 1 and
            cpu.count('char state[80]="' + driver.previous.STK_SUMMARY + '";') == 1 and
            cpu.count('char r13[80]="' + driver.previous.STK_SUMMARY + '";') == 1 and
            'char r14s[80]="' + driver.previous.STK_BAD + '";' in cpu and
            cpu.count('extern uint64_t denali_bastion_diag[8];') == 1 and
            cpu.count('char r14b[80]="' + driver.BSN_TEMPLATE + '";') == 1 and
            cpu.count('render(base+14*width*4*rows,r14b,false);') == 1,
            'missing Z25/Z26 panel rows')
    inputs = (d/'link.filelist').read_text().splitlines()
    require([p for p in inputs if p.endswith('/stack.o')] == [str(d/'stack.o')] and
            (d/'stack.o').is_file() and
            [p for p in inputs if p.endswith('/ipc_kobject.o')] == [str(d/'ipc_kobject.o')],
            'stack or ipc_kobject not recompiled')
    syms = set(subprocess.check_output(
        ['xcrun', 'nm', '-gUj', d/'mach.development.bcm2837'], text=True, timeout=30).splitlines())
    require({'_denali_bastion_diag', '_denali_stack_bad_head', '_denali_fault_state',
             '_denali_exec_stage'} <= syms, 'missing Z26 symbols')
    kernel = work/(driver.PROFILE + '-fileset')/'kernel.macho'
    func_va, bst_va, diag_va, segs, packed = driver.expected_patch(kernel)
    fo = driver.va_to_fileoff(segs, func_va + 0x20)
    with kernel.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as buf:
        require(buf.find((driver.BSN_TEMPLATE + '\0').encode()) >= 0 and
                buf.find((driver.previous.STK_BAD + '\0').encode()) >= 0 and
                buf.find((driver.previous.STK_SUMMARY + '\0').encode()) >= 0 and
                buf.find(b'EXEC FAIL ERRNO\0') >= 0, 'Z26 panel strings missing from kernel')
        require(buf[fo:fo+len(packed)] == packed, 'Z26 binary patch not present in kernel.macho')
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
        'driver_recipe_sha256': sha(ROOT/'tools/denali_26c91_z26_bastion.py'),
        'provider_source_sha256': sha(yoga.PROVIDER),
        'upstream_provider_sha256': sha(yoga.DRIVER/'NativeAES.cpp'),
        'self_test_fix_inherited_from': 'Z18',
        'bastion_patch': {
            'inherits': 'Z25',
            'z25_observed_fault': {
                'pc_offset': '0x045D61D4', 'symbol': '_bastion_profile_retain_transient+0x30',
                'instruction': 'autda x16, x17', 'esr': '0x72000002',
                'slot': '_bastion_globals[0]', 'raw_x16': '0x004B30C000000000',
                'expected_initial_value': 'signed NULL (pacda 0 with context (g, 0x8DC8))',
                'evidence': 'evidence/denali-26c91-z25-live.json',
            },
            'symbol_va': f'0x{func_va:016x}', 'bastion_globals_va': f'0x{bst_va:016x}',
            'diagnostics_symbol_va': f'0x{diag_va:016x}',
            'patch_offset_in_function': '0x20 (immediately after original mutex lock bl at S+0x1C)',
            'patch_bytes': len(packed), 'patch_words': [f'0x{w:08x}' for w in struct.unpack('<18I', packed)],
            'behavior': 'non-trapping load of g=_bastion_globals and raw=*g, xpacd(raw) strip, '
                        'record raw/stripped/g/counter to denali_bastion_diag[0..3], then branch to '
                        'original S+0x68 mov x19,#0 unlock-and-return-NULL epilogue (no autda, x20 untouched)',
            'caller_null_handling': '_sb_evaluate_internal+0xFC cbz x0 -> normal non-bastion path; '
                                    'other caller tests cbnz x0 with separate zero branch',
            'verified_json_sha256_updated': True,
            'panel_row14_fault': 'BSN RHI/RLO/SHI/CNT (raw slot0 hi32/lo32, stripped hi32, call count)',
            'panel_row14_normal': 'STK EVT/CNT/OK/RST (unchanged from Z25)',
        },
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
