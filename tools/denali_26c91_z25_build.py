"""Bind the Z25 stack-cache hardening package to verified 26C91 sources (no device access)."""
import json
import mmap
import os
import subprocess
import sys

import adt
import denali_26c91_accelerator as accelerator
import denali_26c91_yoga_aes as yoga
import denali_26c91_z25_stackcache as driver
import denali_26c91_recovery_update as updater
from denali_26c91_recovery_update import ROOT, require, sha, record

OUT = ROOT/'evidence/denali-26c91-z25-build.json'


def verify(version='Z25'):
    require(version == 'Z25', 'wrong build')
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
            report['bytes'] == driver.INITIAL and report['branches'] == 291, 'different Z25 kernel')
    old = json.loads(previous.read_bytes())
    tree = adt.decode((package/'overlay'/(stem+'.adt')).read_bytes())
    require('/defaults' in tree and {'system-volume-auth-blob', 'base-system-volume-auth-blob'} <=
            tree['/chosen/secure-boot-hashes'].keys(), 'missing firmware defaults or sealed roots')
    require(files[stem+'.trustcache'] ==
            old['files_sha256']['EFI/UniXNU/Payloads/Z24Kernel.macho.trustcache'] and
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
    z22 = driver.previous.previous.previous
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
            'char r2[80]=" PAC  PORT          TYPE          IOB           KOBJ";' in cpu and
            'char r3[80]=" PAC  X17           X8            SCTL          CPSR";' in cpu and
            'char r5[80]=" PAC  KHI           IOLP          X1            STG";' in cpu and
            'char r6[80]=" PAC  SP            FP            X10           X3";' in cpu and
            'if ((info>>28)==6) return "EXEC FAIL ERRNO";' in cpu and
            'char r14[80]=" PAC  PHI           PLO           SLH           SLL";' in cpu and
            'hex(r14+11,unsigned(x0>>32));' in cpu and 'hex(r14+25,unsigned(x0));' in cpu and
            'hex(r14+39,unsigned(sl>>32));' in cpu and 'hex(r14+53,unsigned(sl));' in cpu,
            'missing Z23/Z24 panel rows')
    require(launch.count('denali_exec_stage(0x60000000U | ((unsigned)error & 65535U));') == 1 and
            launch.count('denali_exec_stage(0x10000000U | attempt);') == 1 and
            launch.count('denali_exec_stage(0x20000000U | attempt | ((unsigned)error & 65535U));') == 1 and
            kobject.count('denali_ip_label_soft(ipc_port_t port)') == 1 and
            kobject.count('denali_kobject_get_raw_soft(ipc_port_t port)') == 1 and
            kobject.count('ip_label_get(port)') == 0 and kobject.count('ip_label_put(port, &label);') == 0,
            'missing Z24 exec errno / non-trapping teardown')
    require(stack.count('denali_stack_ok_base(vm_offset_t stack)') == 1 and
            'return stack >= 0xffffffc000000000ULL && stack < 0xffffffffffffffffULL &&\n\t    (stack_addr_mask == 0 || (stack & stack_addr_mask) == ptoa(2));' in stack and
            'vm_offset_t next = (vm_offset_t)__builtin_ptrauth_strip((void *)raw, 2);' in stack and
            stack.count('ptrauth_auth_data') == 0 and
            stack.count('denali_stack_reject(') == 8 and
            stack.count('denali_stack_resets++;') == 6 and
            stack.count('denali_stack_ok++;') == 2 and
            'if (!denali_stack_ok_base(stack)) {\n\t\tdenali_stack_reject(stack, cache->count);\n\t\tsplx(s);\n\t\treturn;\n\t}' in stack and
            'if (stack == 0 || !denali_stack_ok_base(stack)) {' in stack,
            'missing Z25 non-trapping stack cache')
    require(cpu.count('extern uint64_t denali_stack_bad_head, denali_stack_bad_next;') == 1 and
            'extern uint32_t denali_stack_events, denali_stack_count, denali_stack_ok, denali_stack_resets;' in cpu and
            cpu.count('char state[80]="' + driver.STK_SUMMARY + '";') == 1 and
            'hex(state+10,__atomic_load_n(&denali_stack_events,__ATOMIC_RELAXED));' in cpu and
            'hex(state+52,__atomic_load_n(&denali_stack_resets,__ATOMIC_RELAXED));' in cpu and
            cpu.count('char r13[80]="' + driver.STK_SUMMARY + '";') == 1 and
            'memcpy(r13," CALL2",6);' in cpu and
            'for (unsigned i=0;i<7 && i+7<n;i++) hex(r13+6+9*i,calls[i+7]);' in cpu and
            'char r14s[80]="' + driver.STK_BAD + '";' in cpu and
            'const uint64_t bh=__atomic_load_n(&denali_stack_bad_head,__ATOMIC_RELAXED);' in cpu and
            'const uint64_t bn=__atomic_load_n(&denali_stack_bad_next,__ATOMIC_RELAXED);' in cpu and
            'hex(r14s+11,unsigned(bh>>32));' in cpu and 'hex(r14s+25,unsigned(bh));' in cpu and
            'hex(r14s+39,unsigned(bn>>32));' in cpu and 'hex(r14s+53,unsigned(bn));' in cpu,
            'missing Z25 stack cache panel rows')
    inputs = (d/'link.filelist').read_text().splitlines()
    require([p for p in inputs if p.endswith('/stack.o')] == [str(d/'stack.o')] and
            (d/'stack.o').is_file() and
            [p for p in inputs if p.endswith('/ipc_kobject.o')] == [str(d/'ipc_kobject.o')],
            'stack or ipc_kobject not recompiled')
    syms = set(subprocess.check_output(
        ['xcrun', 'nm', '-gUj', d/'mach.development.bcm2837'], text=True, timeout=30).splitlines())
    require({'_denali_stack_bad_head', '_denali_stack_bad_next', '_denali_stack_events',
             '_denali_stack_count', '_denali_stack_ok', '_denali_stack_resets',
             '_denali_fault_state', '_denali_exec_stage'} <= syms, 'missing Z25 symbols')
    kernel = work/(driver.PROFILE + '-fileset')/'kernel.macho'
    with kernel.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as buf:
        require(buf.find((driver.STK_SUMMARY + '\0').encode()) >= 0 and
                buf.find((driver.STK_BAD + '\0').encode()) >= 0 and
                buf.find(b'EXEC FAIL ERRNO\0') >= 0 and
                buf.find(b' PAC  PHI           PLO           SLH           SLL\0') >= 0,
                'Z25 panel strings missing from kernel')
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
        'driver_recipe_sha256': sha(ROOT/'tools/denali_26c91_z25_stackcache.py'),
        'provider_source_sha256': sha(yoga.PROVIDER),
        'upstream_provider_sha256': sha(yoga.DRIVER/'NativeAES.cpp'),
        'self_test_fix_inherited_from': 'Z18',
        'stack_cache_hardening': {
            'inherits': 'Z24',
            'z24_observed_fault': {
                'pc': '_stack_alloc_try+0x4C', 'lr': '0xFFFFFFFF (stale)',
                'esr': '0x72000002', 'instruction': 'autda x16, x17 (inlined stack_get_next(stack))',
                'signed_pointer': 'stack.next at stack + kernel_stack_size - 8',
                'discriminator': 'ptrauth_blend_discriminator(stack, 0xCC48)',
                'discriminator_string': 'stack.next',
                'cache': '_percpu_slot_stack_cache (CPU0 base 0)',
                'cache_head_low32': '0xF9599000',
                'stored_next_raw': '0x000BA7C000000000',
                'chain': ['_stack_alloc_try+0x4C', '_thread_invoke+0x1DC', '_thread_block_reason+0x188',
                          '_thread_preempted_in_kernel+0x1C', '_ml_set_interrupts_enabled_with_debug+0xE0',
                          '_Call_continuation+0x60'],
                'evidence': 'evidence/denali-26c91-z24-live.json',
            },
            'recompiled': 'stack.c (stack.o)',
            'stack_get_next': 'xpacd strip (__builtin_ptrauth_strip(raw, 2)) instead of ptrauth_auth_data; '
                              'non-zero result must pass denali_stack_ok_base or the raw slot is recorded '
                              'and 0 (end of list) is returned',
            'stack_base_rule': 'canonical kernel range 0xffffffc000000000..0xffffffffffffffff and '
                               '(base & stack_addr_mask) == ptoa(2) (0x2000 mod 0x8000 with stack_addr_mask 0x7FFF)',
            'head_validation': 'cache->free and stack_free_list in stack_alloc_try; stack_free_list in '
                               'stack_alloc_internal and stack_collect; cache->free, stack_free_list and the '
                               'incoming stack in stack_free_stack; implausible heads are recorded and the '
                               'list cleared (free=0, count=0) so a fresh stack is allocated',
            'diagnostics_symbols': ['_denali_stack_bad_head', '_denali_stack_bad_next', '_denali_stack_events',
                                    '_denali_stack_count', '_denali_stack_ok', '_denali_stack_resets'],
            'panel_rows': {
                'row14_normal': 'STK EVT/CNT/OK/RST',
                'row13_fault': 'STK EVT/CNT/OK/RST when the frame count is <= 7, else CALL2',
                'row14_fault': 'STK HDHI/HDLO/NXHI/NXLO (full 64 bits of the rejected head and next slot)',
            },
            'display_and_stack_cache_only': True,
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
