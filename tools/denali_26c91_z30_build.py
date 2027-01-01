"""Bind the Z29 T0SZ/PAC-signed-NULL root fix and PAC telemetry package (no device access)."""
import json
import mmap
import os
import subprocess
import sys

import adt
import denali_26c91_accelerator as accelerator
import denali_26c91_yoga_aes as yoga
import denali_26c91_z30_pacfix as driver
import denali_26c91_recovery_update as updater
from denali_26c91_recovery_update import ROOT, require, sha, record

OUT = ROOT/'evidence/denali-26c91-z30-build.json'


def verify(version='Z30'):
    require(version == 'Z30', 'wrong build')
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
            report['bytes'] == driver.INITIAL and report['branches'] == 291 and
            report['missing'] == report['stubbed'] == 0, 'different Z30 kernel')
    old = json.loads(previous.read_bytes())
    tree = adt.decode((package/'overlay'/(stem+'.adt')).read_bytes())
    require('/defaults' in tree and {'system-volume-auth-blob', 'base-system-volume-auth-blob'} <=
            tree['/chosen/secure-boot-hashes'].keys(), 'missing firmware defaults or sealed roots')
    require(files[stem+'.trustcache'] ==
            old['files_sha256']['EFI/UniXNU/Payloads/Z29Kernel.macho.trustcache'] and
            old['args'] == driver.loader.arguments(tag), 'trust cache or boot arguments changed')
    d = work/driver.PROFILE
    provider = (d/'DenaliRecoveryDisk.cpp').read_text()
    cpu = (d/'ArmCpu.cpp').read_text()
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
            'missing Z22 39-bit user address space tables')
    # Z29 new pre-sign T0SZ=25 establishment at pmap_init entry.
    pinit = pmap.index('void\npmap_init(\n\tvoid)\n{')
    z29_blk = pmap.index('0x5A29C0DEULL', pinit)
    first_zone = pmap.index('zone_create_ext("pmap"', pinit)
    require(pinit < pmap.index('msr tcr_el1, %0', pinit) < z29_blk < first_zone and
            pmap.count('denali_exit_info[100] = v26;') == 1 and
            pmap.count('denali_exit_info[101] = v25;') == 1 and
            pmap.count('denali_exit_info[97] = tcr1;') == 1,
            'Z29 pmap_init T0SZ pre-init self-test/hook not in expected position')
    require(cpu.count('extern "C" uint64_t native_pac_keys[11];') == 1 and
            cpu.count('static uint32_t z29_fault_drawn=0;') == 1 and
            cpu.count('static bool denali_exit_rows(uintptr_t base)') == 1 and
            cpu.count('denali_exit_rows(base)') == 2 and
            'if (akl==native_pac_keys[4]) mflg|=0x10000U;' in cpu and
            'for (unsigned s16=0; s16<65536U; ++s16)' in cpu and
            all(('"' + t + '"') in cpu for t in (
                '      X16H          X16L          PKH           PKL',
                '      X17H          X17L          N2H           MFLG',
                '      S16A          S16B          TCRL          TFIX',
                '      V26H          V25H          AKL           NKL',
                '      UAL           UAH           UPL           UPH',
                '      UES           KRC           UCN           UHC',
            )), 'Z30 kernel-fault panel rows incomplete')
    require(launch.count('denali_exec_stage(0x60000000U | ((unsigned)error & 65535U));') == 1 and
            kobject.count('denali_ip_label_soft(ipc_port_t port)') == 1 and
            kobject.count('denali_kobject_get_raw_soft(ipc_port_t port)') == 1 and
            stack.count('denali_stack_ok_base(vm_offset_t stack)') == 1 and
            'uint64_t denali_bastion_diag[8] __attribute__((aligned(64)));' in stack and
            ke.count(driver.previous.previous.KE_ARRAY_NEW) == 1 and
            ke.count('denali_exit_info[80] = denali_ut') == 1 and
            sleh.count('uint64_t z29_kl = 0;') == 1 and
            sleh.count('__atomic_store_n(&denali_exit_info[64], denali_dfar, __ATOMIC_RELAXED);') == 1 and
            sleh.count('__atomic_store_n(&denali_exit_info[72], denali_dfar, __ATOMIC_RELAXED);') == 1 and
            'if ((info>>28)==6) return "EXEC FAIL ERRNO";' in cpu,
            'inherited Z24/Z25/Z27/Z28 hooks missing')

    inputs = (d/'link.filelist').read_text().splitlines()
    for obj in ('kern_exit.o', 'sleh.o', 'stack.o', 'ipc_kobject.o', 'pmap.o', 'pmap_data.o'):
        require([p for p in inputs if p.endswith('/' + obj)] == [str(d/obj)] and
                (d/obj).is_file(), f'{obj} link input check failed')
    nm_u_sleh = set(subprocess.check_output(
        ['xcrun', 'nm', '-u', str(d/'sleh.o')], text=True, timeout=30).splitlines())
    nm_u_pmap = set(subprocess.check_output(
        ['xcrun', 'nm', '-u', str(d/'pmap.o')], text=True, timeout=30).splitlines())
    require('_denali_exit_info' in nm_u_sleh and '_denali_exit_info' in nm_u_pmap,
            'sleh.o / pmap.o not linked against denali_exit_info')
    syms = set(subprocess.check_output(
        ['xcrun', 'nm', '-gUj', d/'mach.development.bcm2837'], text=True, timeout=30).splitlines())
    require({'_denali_exit_info', '_denali_bastion_diag', '_denali_stack_bad_head',
             '_denali_fault_state', '_denali_exec_stage', '_native_pac_keys'} <= syms,
            'missing Z30 global symbols')
    kernel = work/(driver.PROFILE + '-fileset')/'kernel.macho'
    z26 = driver
    while not hasattr(z26, 'expected_patch'):
        z26 = z26.previous
    func_va, _bva, _dva, segs, packed = z26.expected_patch(kernel)
    fo = z26.va_to_fileoff(segs, func_va + 0x20)
    with kernel.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as buf:
        for t in ('      X16H          X16L          PKH           PKL',
                  '      X17H          X17L          N2H           MFLG',
                  '      S16A          S16B          TCRL          TFIX',
                  '      V26H          V25H          AKL           NKL',
                  '      UAL           UAH           UPL           UPH',
                  '      UES           KRC           UCN           UHC',
                  '      NS            CLO           CHI           CSF',
                  '      FL            FH            ESR           KRC'):
            require(buf.find((t + '\0').encode()) >= 0, f'Z30 row template missing from kernel.macho: {t}')
        require(buf.find(b'EXEC FAIL ERRNO\0') >= 0, 'EXEC FAIL ERRNO string missing')
        require(buf[fo:fo+len(packed)] == packed, 'Z26 bastion binary patch not present in Z30 kernel.macho')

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
        'driver_recipe_sha256': sha(ROOT/'tools/denali_26c91_z30_pacfix.py'),
        'provider_source_sha256': sha(yoga.PROVIDER),
        'upstream_provider_sha256': sha(yoga.DRIVER/'NativeAES.cpp'),
        'self_test_fix_inherited_from': 'Z18',
        'z28_live_reference': {
            'evidence': 'evidence/denali-26c91-z28-live.json',
            'photo': 'IMG_0352',
            'fault_pc_offset': '0x0495B118',
            'fault_symbol': '_ipc_port_lock_check_aligned+0x54',
            'fault_instruction': 'autda x16, x17',
            'esr': '0x72000002 (ESR_EC_PAC_FAIL 0x1C, DA key)',
            'iol_pointer': '0x007BE44000000000 (signed NULL; low 38 bits 0, bit 38 = 1)',
            'io_bits': '0x219 (IKOT_HOST_PRIV=25, IO_STATE_IN_SPACE_IMMOVABLE=2)',
            'salt16': '0x63D6 (0x61BD + 0x219)',
            'call_chain': ['_sleh_synchronous', '_mach_syscall', '_ipc_port_copyout_send',
                          '_ipc_object_copyout', '_ipc_port_lock_check_aligned'],
            'trajectory': {'launch_calls': '0x153', 'svc': '0x174', 'other_ec': '0x24000201',
                          'last_bsd': '0x00210002 (access(33) ENOENT)', 'queries': 16},
        },
        't0sz_pacfix': {
            'root_cause': ('Z22 switched TCR_EL1.T0SZ lazily from 26 to 25 in pmap_switch_user_ttb at first '
                           'user pmap activation and never restored 26. PACDA/AUTDA/XPACD on NULL/low-half '
                           'data pointers place PAC according to T0SZ: Z25 on-device xpacd(0x004B30C000000000) '
                           '= 0x0000004000000000 proved runtime width 39 bits (PAC in [63:39]). Four failing '
                           'slots (Z23 iol_pointer, Z24 stack.next, Z25 bastion[0], Z28 iol_pointer) all held '
                           'signed NULLs with 26-bit PAC in [63:38] and bit 38 (PAC LSB) = 1, which AUTDA '
                           'under T0SZ=25 rejects. IA-key code pointers use T1SZ=26 (unchanged).'),
            'z29_supersede_note': ('Z29 首版曾写入 SanDisk 但未在 Surface 上机：核验 _pmap_init 机器码发现 Apple clang 将内联汇编中的分号视为注释起始符，导致 msr tcr_el1 后的 isb 与 tlbi 后的 dsb/isb 被丢弃。Z30 将所有多指令内联汇编改用换行符分隔并在 verify() 中直接反汇编 pmap.o 与 ArmCpu.o 断言 msr 后紧跟 isb 且 pacda/dsb 完整出现。Z29 在 U 盘上的文件将由 Z30 替换。'),
            'fix': ('pmap_init() entry (before zone_create_ext, ipc_init, host_init, stack caches and policy '
                    'init) sets TCR_EL1.T0SZ=25 permanently (and flushes TLB) so every PACDA and AUTDA from '
                    'the very beginning uses identical 39-bit data PAC placement. Steady-state TCR_EL1 is '
                    'identical to Z22-Z28 (T1SZ=26, T0SZ=25); user pmap tables/geometry unchanged.'),
            'self_test': ('Runs inside pmap_init entry using pure-register pacda on NULL and '
                          '0x1234567800000000 with modifier 0xDEADBEEF under T0SZ=26 then T0SZ=25 '
                          '(no TTBR0 dereference); stores [96] tcr before, [97] tcr after (T0SZ=25), '
                          '[100]/[101] NULL signatures under 26/25, [102]/[103] non-NULL signatures, '
                          '[104] = 0x5A29C0DE completion marker.'),
            'key_monitor': 'sleh.c handle_user_abort stores APDAKeyLo_EL1 baseline [88], latest [89], init flag [91], change count [92]',
            'fault_panel_rows': {
                'row2': 'X16H, X16L (stored x16 hi/lo), PKH, PKL (re-signed NULL pacda(0,x17) under current TCR hi/lo)',
                'row3': 'X17H, X17L (modifier hi/lo), N2H (pacda(0,x17) under T0SZ=26 hi32), MFLG flags',
                'row4': 'CALL first 5 kernel-relative frame return addresses',
                'row5': 'S16A, S16B (first two matching salt16 or FFFFFFFF), TCRL (live TCR_EL1 low32), TFIX ([97])',
                'row6': 'V26H ([100] hi32), V25H ([101] hi32), AKL (APDAKeyLo low32), NKL (native_pac_keys[4] low32)',
                'row13': 'UAL, UAH (last unhandled user FAR lo/hi), UPL, UPH (last user PC lo/hi)',
                'row14': 'UES (last user ESR low32), KRC (codes[0]), UCN (unhandled count), UHC (FAR>=256GiB count)',
            },
            'mflg_bits': {
                '0x1': 'cur_null == x16 (stored signature valid under current TCR/key/modifier)',
                '0x2': 'n26_null == x16 (stored signature matches pacda under T0SZ=26)',
                '0x4': 'at least one salt16 matched in 0..65535 brute force',
                '0x8': 'pmap_init self-test completion marker present',
                '0x10': 'pacda(NULL,0xDEADBEEF) differs between T0SZ=26 and T0SZ=25 on hardware',
                'bits8..15': 'salt16 brute-force match count (low 8 bits)',
                '0x10000': 'live APDAKeyLo_EL1 == native_pac_keys[4]',
                '0x20000': 'zero APDA key changes observed by sleh monitor',
            },
        },
        'bastion_patch_inherited_from': 'Z26',
        'user_address_space': {
            'kernel_t0sz_boot': 26, 'user_t0sz': 25, 'user_va_bits': 39,
            'runtime_t0sz_from_pmap_init': 25, 'kernel_t1sz_runtime': 26,
            'user_max_address': '0x0000008000000000', 'user_root_level': 1,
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
