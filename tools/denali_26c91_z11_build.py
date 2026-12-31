"""Bind the private Z11 package to the verified 26C91 sources without touching any device."""
import json
import os
import sys

import adt
import denali_26c91_accelerator as driver
import denali_26c91_recovery_update as updater
from denali_26c91_recovery_update import ROOT, require, sha, record

OUT = ROOT/'evidence/denali-26c91-z11-build.json'


def verify():
    tag, previous, receipt, pin, folder, bundle = updater.VERSIONS['Z11']
    package = updater.media.WORK/folder
    files = updater.validated(package, bundle, tag, updater.base(previous, receipt, pin))
    meta = json.loads((package/'bundle.json').read_bytes())
    work = ROOT/'build'/meta['kernel_folder']
    require(work.parent == ROOT/'build' and work.resolve(strict=True)==work and
            work.name.startswith('z11-kernel-'), 'unexpected build path')
    image, report = driver.loader.pinned(work,driver.sources,tag=tag)
    require(meta['kernel_report']==sha(image.with_name('verified.json')) and
            files['EFI/UniXNU/Payloads/Z11Kernel.macho']==report['sha256'] and
            report['bytes']==driver.INITIAL and report['branches']==291, 'different Z11 kernel')
    old = json.loads(previous.read_bytes())
    tree = adt.decode((package/'overlay/EFI/UniXNU/Payloads/Z11Kernel.macho.adt').read_bytes())
    require('/defaults' in tree and {'system-volume-auth-blob','base-system-volume-auth-blob'} <=
            tree['/chosen/secure-boot-hashes'].keys(), 'missing firmware defaults or sealed roots')
    require(files['EFI/UniXNU/Payloads/Z11Kernel.macho.trustcache']==
            old['files_sha256']['EFI/UniXNU/Payloads/Z10Kernel.macho.trustcache'] and
            old['args']==driver.loader.arguments(tag), 'trust cache or boot arguments changed')
    d = work/driver.PROFILE
    provider = (d/'DenaliRecoveryDisk.cpp').read_text()
    cpu = (d/'ArmCpu.cpp').read_text()
    require('reportWriteProtection(bool *ro) override { *ro=true;' in provider and
            'if (buffer->getDirection()!=kIODirectionIn) return kIOReturnNotWritable;' in provider and
            cpu.count('submit(1,')==cpu.count('submit(1,2,')==1 and
            'h.readable_geometry()' in cpu, 'expected read-only Samsung')
    base = json.loads((d/'accelerator.json').read_bytes())
    return base | {
        'version':driver.abi.release.VERSION, 'tag':tag, 'kind':'package verification only',
        'previous_usb_receipt_sha256':pin, 'bundle_sha256':bundle, 'kernel_sha256':report['sha256'],
        'kernel_bytes':report['bytes'], 'kernel_report_sha256':meta['kernel_report'],
        'closure':report['closure'], 'members':report['members'], 'missing':report['missing'],
        'stubbed':report['stubbed'], 'linked_branches':report['branches'],
        'trust_cache_unchanged':True, 'boot_arguments_unchanged':True,
        'defaults_node':True, 'root_authentication_blobs':2, 'internal_writes_enabled':False,
        'hardware_test_performed_by_this_check':False, 'runtime_selftests_performed_by_this_check':False,
        'driver_recipe_sha256':sha(ROOT/'tools/denali_26c91_accelerator.py'),
        'upstream_provider_sha256':sha(driver.DRIVER/'NativeAES.cpp')}


if __name__ == '__main__':
    os.umask(0o077)
    require(sys.argv[1:]==['--record'], 'only record the Z11 package')
    record(OUT,verify())
