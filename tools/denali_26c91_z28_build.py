"""Bind the Z28 user-abort SIGSEGV telemetry package to verified 26C91 sources (no device access)."""
import json
import mmap
import os
import subprocess
import sys

import adt
import denali_26c91_accelerator as accelerator
import denali_26c91_yoga_aes as yoga
import denali_26c91_z28_userabort as driver
import denali_26c91_recovery_update as updater
from denali_26c91_recovery_update import ROOT, require, sha, record

OUT = ROOT/'evidence/denali-26c91-z28-build.json'


def verify(version='Z28'):
    require(version == 'Z28', 'wrong build')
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
            report['bytes'] == driver.INITIAL and report['branches'] == 291, 'different Z28 kernel')
    old = json.loads(previous.read_bytes())
    tree = adt.decode((package/'overlay'/(stem+'.adt')).read_bytes())
    require('/defaults' in tree and {'system-volume-auth-blob', 'base-system-volume-auth-blob'} <=
            tree['/chosen/secure-boot-hashes'].keys(), 'missing firmware defaults or sealed roots')
    require(files[stem+'.trustcache'] ==
            old['files_sha256']['EFI/UniXNU/Payloads/Z27Kernel.macho.trustcache'] and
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
            'fault_addr_bitmask(64 - DENALI_USER_T0SZ, 54)' in sleh,
            'missing Z22 39-bit user address space')
    require(cpu.count('extern "C" void denali_fault_state(const uint64_t *s)') == 2 and
            'if ((info>>28)==6) return "EXEC FAIL ERRNO";' in cpu,
            'missing Z23/Z24 fault panel')
    require(launch.count('denali_exec_stage(0x60000000U | ((unsigned)error & 65535U));') == 1 and
            launch.count('denali_exec_stage(0x10000000U | attempt);') == 1 and
            kobject.count('denali_ip_label_soft(ipc_port_t port)') == 1 and
            kobject.count('denali_kobject_get_raw_soft(ipc_port_t port)') == 1, 'missing Z24 hooks')
    require(stack.count('denali_stack_ok_base(vm_offset_t stack)') == 1 and
            'uint64_t denali_bastion_diag[8] __attribute__((aligned(64)));' in stack,
            'missing Z25 stack cache or Z26 bastion globals')
    require(ke.count(driver.KE_ARRAY_NEW) == 1 and
            ke.count('denali_exit_info[80] = denali_ut') == 1 and
            ke.count('denali_exit_info[82] = denali_ut') == 1 and
            ke.count('denali_exit_info[84] = p->p_exit_reason') == 1, 'missing Z28 kern_exit additions')
    require(sleh.count('extern uint64_t denali_exit_info[128];') == 1 and
            sleh.count('__atomic_store_n(&denali_exit_info[64], denali_dfar, __ATOMIC_RELAXED);') == 1 and
            sleh.count('__atomic_store_n(&denali_exit_info[72], denali_dfar, __ATOMIC_RELAXED);') == 1 and
            sleh.count('denali_dfar >= 0x4000000000ULL') == 1 and
            sleh.count('\tboot_progress_user_abort(state, esr, fault_addr);\n') == 1,
            'missing Z28 sleh.c user abort capture')
    require(cpu.count('extern "C" uint64_t denali_exit_info[128];') == 1 and
            cpu.count('static void denali_hex4(') == 1 and
            cpu.count('static bool denali_exit_rows(uintptr_t base)') == 1 and
            cpu.count('denali_exit_rows(base)') == 2 and
            'char r2[80]="      NS            CLO           CHI           CSF";' in cpu and
            'char r7[80]="      RV            GST           ERP           LEN";' in cpu,
            'missing Z28 panel rows')
    inputs = (d/'link.filelist').read_text().splitlines()
    for obj in ('kern_exit.o', 'sleh.o', 'stack.o', 'ipc_kobject.o'):
        require([p for p in inputs if p.endswith('/' + obj)] == [str(d/obj)] and
                (d/obj).is_file(), f'{obj} link input check failed')
    nm_u_sleh = set(subprocess.check_output(
        ['xcrun', 'nm', '-u', str(d/'sleh.o')], text=True, timeout=30).splitlines())
    require('_denali_exit_info' in nm_u_sleh, 'sleh.o not linked against denali_exit_info')
    syms = set(subprocess.check_output(
        ['xcrun', 'nm', '-gUj', d/'mach.development.bcm2837'], text=True, timeout=30).splitlines())
    require({'_denali_exit_info', '_denali_bastion_diag', '_denali_stack_bad_head',
             '_denali_fault_state', '_denali_exec_stage'} <= syms, 'missing Z28 symbols')
    kernel = work/(driver.PROFILE + '-fileset')/'kernel.macho'
    z26 = driver
    while not hasattr(z26, 'expected_patch'):
        z26 = z26.previous
    func_va, _bva, _dva, segs, packed = z26.expected_patch(kernel)
    fo = z26.va_to_fileoff(segs, func_va + 0x20)
    with kernel.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as buf:
        for t in ('      NS            CLO           CHI           CSF',
                  '      RV            GST           ERP           LEN',
                  '      FL            FH            ESR           KRC',
                  '      PL            PH            CNT           FLG',
                  '      ML            MH            MES           MKC',
                  '      XL            XH            HC            FT',
                  '      UL            UH            UEX           UCD'):
            require(buf.find((t + '\0').encode()) >= 0, f'Z28 row template missing from kernel.macho: {t}')
        require(buf.find(b'EXEC FAIL ERRNO\0') >= 0, 'EXEC FAIL ERRNO string missing')
        require(buf[fo:fo+len(packed)] == packed, 'Z26 bastion binary patch not present in Z28 kernel.macho')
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
        'driver_recipe_sha256': sha(ROOT/'tools/denali_26c91_z28_userabort.py'),
        'provider_source_sha256': sha(yoga.PROVIDER),
        'upstream_provider_sha256': sha(yoga.DRIVER/'NativeAES.cpp'),
        'self_test_fix_inherited_from': 'Z18',
        'user_abort_telemetry': {
            'inherits_from': 'Z27 exit reason capture + Z26 Bastion patch + Z25 stack self-healing + Z22 39-bit pmap',
            'z27_live_evidence': 'evidence/denali-26c91-z27-live.json',
            'z27_observed': {
                'panic_call_offset': '0x052F2500', 'panic_format_offset': '0x00280811',
                'unique_format_ref_offset': '0x052F25B8', 'panic_bl_offset': '0x052F25CC',
                'osr_namespace': 2, 'osr_namespace_name': 'OS_REASON_SIGNAL',
                'osr_code': 11, 'signal': 'SIGSEGV (11)', 'rv': 11,
                'csflags': '0x22014A01 (CS_KILLED bit 0x01000000 = 0)',
                'description': 'NONE (exit_reason_get_string_desc NULL, fallback "none")',
                'last_bsd': '0x004A0000 (mprotect(74) err=0)',
            },
            'sleh_handle_user_abort_slots': {
                '64': 'last fault_addr (FAR, full 64-bit)',
                '65': 'last get_saved_state_pc(state) (user PC, full 64-bit)',
                '66': 'last ESR (full 64-bit register value)',
                '67': 'last codes[0] (vm_fault result kern_return_t or fault code)',
                '68': 'unhandled user abort count',
                '72': 'max fault_addr (FAR) among unhandled user aborts',
                '73': 'ESR at max FAR',
                '74': 'codes[0] at max FAR',
                '75': 'user PC at max FAR',
                '76': 'count of unhandled user aborts with FAR >= 0x4000000000 (256 GiB)',
                '77': 'last fault_type (vm_prot_t)',
                '78': 'last fault_code (fault_status_t)',
            },
            'kern_exit_proc_handle_critical_exit_slots': {
                '80': 'uu_exception (Mach exception type)',
                '81': 'uu_code (mach_exception_code_t)',
                '82': 'uu_subcode (fault address passed by handle_ux_exception to threadsignal)',
                '84': 'exit_reason osr_flags (0x4 = FROM_USERSPACE, 0x400 = SHAREDREGION_FAULT)',
            },
            'panel_hex_fields_at_offsets_11_25_39_53': {
                'row2': 'NS, CLO, CHI, CSF + proc name at 62',
                'row3': 'FL (last FAR lo32), FH (last FAR hi32), ESR (last ESR lo32), KRC (codes[0])',
                'row4': 'PL (last PC lo32), PH (PC hi32), CNT (unhandled count), FLG (osr_flags)',
                'row5': 'ML (max FAR lo32), MH (max FAR hi32), MES (max ESR lo32), MKC (max codes[0])',
                'row6': 'XL (max PC lo32), XH (max PC hi32), HC (FAR>=256GiB count), FT (fault_type)',
                'row7': 'RV, GST, ERP, LEN + proc name at 62',
                'row13': 'UL (uu_subcode lo32), UH (uu_subcode hi32), UEX (uu_exception), UCD (uu_code)',
                'row14': 'DESC1 + 64 chars (description text, expected NONE at start)',
                'rows8..12': 'log_rows unchanged (PID1, EXEC/CALLS, SVC/OTHER EC/PID1 BSD, LAST ERR/REGION, QUERY)',
            },
            'anti_overwrite': 'inherited unchanged from Z27',
        },
        'bastion_patch_inherited_from': 'Z26',
        'user_address_space': {
            'kernel_t0sz_boot': 26, 'user_t0sz': 25, 'user_va_bits': 39,
            'user_max_address': '0x0000008000000000', 'user_root_level': 1,
            'kernel_pmap_unchanged': True, 'ttbr1_t1sz_boot': 26,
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
