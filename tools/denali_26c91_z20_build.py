"""Bind the Z20 chain-fix diagnostic package to verified 26C91 sources (no device access)."""
import json
import os
import sys

import adt
import denali_26c91_accelerator as accelerator
import denali_26c91_yoga_aes as yoga
import denali_26c91_z20_chain as driver
import denali_26c91_recovery_update as updater
from denali_26c91_recovery_update import ROOT, require, sha, record

OUT = ROOT/'evidence/denali-26c91-z20-build.json'


def verify(version='Z20'):
    require(version == 'Z20', 'wrong build')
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
            report['bytes'] == driver.INITIAL and report['branches'] == 291, 'different Z20 kernel')
    old = json.loads(previous.read_bytes())
    tree = adt.decode((package/'overlay'/(stem+'.adt')).read_bytes())
    require('/defaults' in tree and {'system-volume-auth-blob', 'base-system-volume-auth-blob'} <=
            tree['/chosen/secure-boot-hashes'].keys(), 'missing firmware defaults or sealed roots')
    require(files[stem+'.trustcache'] ==
            old['files_sha256']['EFI/UniXNU/Payloads/Z19Kernel.macho.trustcache'] and
            old['args'] == driver.loader.arguments(tag), 'trust cache or boot arguments changed')
    d = work/driver.PROFILE
    provider = (d/'DenaliRecoveryDisk.cpp').read_text()
    cpu = (d/'ArmCpu.cpp').read_text()
    debug = (d/'debug.c').read_text()
    require('reportWriteProtection(bool *ro) override { *ro=true;' in provider and
            'if (buffer->getDirection()!=kIODirectionIn) return kIOReturnNotWritable;' in provider and
            cpu.count('submit(1,') == cpu.count('submit(1,2,') == 1 and
            'h.readable_geometry()' in cpu, 'expected read-only Samsung')
    require(debug.count('0xffffff8000000000ULL') == 2 and
            'first_lr = frame0[1] & 0x0000ffffffffffffULL;' in debug and
            'first_fp, first_next, first_lr);' in debug and
            '0xfffffff000000000ULL' not in debug and
            cpu.count('uintptr_t fp, uintptr_t next, uintptr_t lr) {') == 1 and
            'memcpy(line + 49, "MAX", 3);' in cpu and 'hex64(line + 53, max);' in cpu and
            'memcpy(line + 70, cond, 5);' in cpu and
            'memcpy(c1 + 27, "NEXT", 4);' in cpu and 'hex64(c1 + 52, (uint64_t)lr);' in cpu,
            'missing Z20 chain diagnostics')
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
        'driver_recipe_sha256': sha(ROOT/'tools/denali_26c91_z20_chain.py'),
        'provider_source_sha256': sha(yoga.PROVIDER),
        'upstream_provider_sha256': sha(yoga.DRIVER/'NativeAES.cpp'),
        'self_test_fix_inherited_from': 'Z18',
        'panic_map_diagnostics': {
            'inherits': 'Z19',
            'z19_observed_call': '0x04B7BF68', 'z19_observed_format': '0x0022D714',
            'z19_observed_va': '0x00000073FA000000', 'z19_observed_pmap': '0xfffffff4d7ac06a0',
            'z19_observed_check': 'HIGH', 'z19_observed_chain_entries': 0,
            'stack_bound_fix': 'kernel_map starts at 0xffffffe000000000; accept frames in [0xffffff8000000000, 0xfffffffc00000000)',
            'rows_replaced': [2, 3, 4],
            'row2': 'MAP VA <va> PMAP <pmap> K|U MAX <pmap->max> ZERO|LOW|HIGH|OTHER',
            'row3': 'CHAIN <first 8 kernel return-address offsets>, or CHAIN FP <x29> NEXT <fp[0]> LR <fp[1] masked> when empty',
            'row4': 'CHAIN2 <next 8 kernel return-address offsets>',
            'display_only': True,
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
