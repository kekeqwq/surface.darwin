"""Prepare real NS1 device characteristics and observe its whole-media path.

Both commands work exclusively on the local source and package. Only an
on-device observation can establish that the whole IOMedia was published.
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import denali_26c91_accelerator as base
from denali_26c91_disk_kernel import old, field, one, require, sha, ROOT
from denali_26c91_recovery_kernel import storage
from denali_protection_evidence import record

OBSERVER = ROOT/'probe/DenaliSamsungMedia.inc'
REPORT = ROOT/'evidence/denali-26c91-media-objects.json'


def characteristics(src):
    header = '#include <IOKit/storage/IOStorageProtocolCharacteristics.h>'
    src = one(src,header,header+'\n#include <IOKit/storage/IOStorageDeviceCharacteristics.h>')
    src = one(src, '    OSString *kind=OSString::withCString("PCI-Express");',
              '    OSString *kind=OSString::withCString(kIOPropertyPhysicalInterconnectTypePCIExpress);')
    start = src.index('bool DenaliRecoveryDisk::start(IOService *provider) {')
    end = src.index('IOReturn DenaliRecoveryDisk::doAsyncReadWrite(',start)
    pos = '    if (!ready) return false;\n    registerService();'
    method = one(src[start:end],pos,'''    if (!ready) return false;
    OSDictionary *device=OSDictionary::withCapacity(3);
    OSString *vendor=OSString::withCString(getVendorString());
    OSString *product=OSString::withCString(getProductString());
    OSString *type=OSString::withCString(kIOPropertyMediumTypeSolidStateKey);
    ready=device && vendor && product && type &&
        device->setObject(kIOPropertyVendorNameKey,vendor) &&
        device->setObject(kIOPropertyProductNameKey,product) &&
        device->setObject(kIOPropertyMediumTypeKey,type) &&
        setProperty(kIOPropertyDeviceCharacteristicsKey,device);
    OSSafeReleaseNULL(type);
    OSSafeReleaseNULL(product);
    OSSafeReleaseNULL(vendor);
    OSSafeReleaseNULL(device);
    if (!ready) return false;
    registerService();''')
    return src[:start]+method+src[end:]


def sources(end):
    out = base.sources(end)
    out['DenaliRecoveryDisk.cpp'] = characteristics(out['DenaliRecoveryDisk.cpp'])
    pos = 'static IOService *samsung;'
    svc = one(out['DenaliRecoveryStorage.cpp'],pos,pos+'\n\n'+OBSERVER.read_text())
    pos = '        d91_note(247,0x06000000);'
    out['DenaliRecoveryStorage.cpp'] = one(svc,pos,pos+'\n    else denali_ns1_started=true;')
    cpu = one(out['ArmCpu.cpp'],'bytes=16*width*4*rows;', 'bytes=17*width*4*rows;')
    pos = '    static void denali_sampler(void *,wait_result_t) {'
    cpu = one(cpu,pos,'''    unsigned denali_samsung_media(void);
    static unsigned media_snapshot;
'''+pos)
    pos = '            __atomic_store_n(&stamp,sec,__ATOMIC_RELAXED);'
    cpu = one(cpu,pos,'''            const unsigned flags=denali_samsung_media();
            if (!denali_launch_active()) break;
            __atomic_store_n(&media_snapshot,flags,__ATOMIC_RELEASE);
'''+pos)
    pos = '    render(base+15*width*4*rows,status,false);'
    out['ArmCpu.cpp'] = one(cpu,pos,pos+'''
    const unsigned snap=__atomic_load_n(&media_snapshot,__ATOMIC_ACQUIRE);
    char disk[80]=" SSD               WHOLE             BSD               ACCESS";
    hex(disk+10,snap&255U);
    hex(disk+28,(snap>>8)&255U);
    hex(disk+46,(snap>>16)&255U);
    hex(disk+64,snap>>24);
    render(base+16*width*4*rows,disk,false);''')
    return out


def qualify():
    sample = sources(base.INITIAL)
    disk, service, cpu = (sample[p] for p in ('DenaliRecoveryDisk.cpp','DenaliRecoveryStorage.cpp','ArmCpu.cpp'))
    require(disk.index('setProperty(kIOPropertyDeviceCharacteristicsKey,device);') < disk.index('registerService();')
            and 'reportWriteProtection(bool *ro) override { *ro=true;' in disk and
            'if (buffer->getDirection()!=kIODirectionIn) return kIOReturnNotWritable;' in disk and
            cpu.count('submit(1,')==cpu.count('submit(1,2,')==1 and 'denali_media_write' not in disk and
            'denali_media_flush' not in disk and 'samsung->getChildIterator(gIOServicePlane)' in service and
            'if (count==1) return result|matched;' in service, 'unexpected disk path or read/write policy')
    env = dict(field.runtime.environment(),ZERO_AR_DATE='1')
    with tempfile.TemporaryDirectory(prefix='ns1-identity-',dir=ROOT/'build') as d:
        dest = Path(d)
        names = ['DenaliRecoveryDisk.cpp','DenaliRecoveryStorage.cpp','ArmCpu.cpp']
        for name in names:
            (dest/name).write_text(sample[name])
        old.archive(dest,env)
        _, block, registry = storage(dest,env,disk_source=dest/names[0],service_source=dest/names[1])

        def symbols(path,flags):
            return set(subprocess.check_output(['xcrun','nm',flags,path],text=True,timeout=10).splitlines())
        require('_denali_samsung_media' in symbols(registry,'-gjU') and
                '_denali_samsung_media' in symbols(dest/'ArmCpu.o','-uj') and
                '_denali_recovery_read' in symbols(block,'-uj') and
                not {'_denali_media_write','_denali_media_flush'} & symbols(block,'-uj'), 'wrong read-only adapter')
        return {'version':'27.3.1','build':'26C91','observer_sha256':sha(OBSERVER),
                'source_sha256':{name:sha(dest/name) for name in names},
                'device':'Samsung NVMe NS1','medium':'Solid State','sectors':2000409264,'logical_bytes':512,
                'required_for_complete_read_only_sample':{'SSD':7,'WHOLE':7,'BSD':7,'ACCESS':1},
                'cross_compiled':True,'internal_writes_enabled':False,'linked_into_boot_image':False,
                'hardware_sample_observed':False,'disk_utility_observed':False}


def verify(work, *, generate=sources):
    report = base.verify(work, generate=generate)
    d = work/base.PROFILE
    syms = set(subprocess.check_output(['xcrun','nm','-gUj',d/'mach.development.bcm2837'],
                                       text=True,timeout=30).splitlines())
    require({'_denali_samsung_media','_denali_recovery_read'} <= syms and
            not {'_denali_media_write','_denali_media_flush'} & syms, 'unexpected Samsung linkage')
    disk = (d/'DenaliRecoveryDisk.cpp').read_text()
    cpu = (d/'ArmCpu.cpp').read_text()
    require(disk.index('setProperty(kIOPropertyDeviceCharacteristicsKey,device);') < disk.index('registerService();')
            and 'reportWriteProtection(bool *ro) override { *ro=true;' in disk and
            'if (buffer->getDirection()!=kIODirectionIn) return kIOReturnNotWritable;' in disk and
            cpu.count('submit(1,')==cpu.count('submit(1,2,')==1 and
            'const unsigned flags=denali_samsung_media();' in cpu, 'unexpected media policy')
    return report


if __name__=='__main__':
    os.umask(0o077)
    if sys.argv[1:]==['--compile-objects']:
        record(REPORT,qualify())
    else:
        require(sys.argv[1:]==['--build'],'only prepare Z12 or its media objects')
        import denali_26c91_media_identity as driver
        kernel = base.rk.build(base.INITIAL,generate=driver.sources,extra_units=base.EXTRA,tag='z12',
                               storage_inputs=base.members,denali_gop=True,denali_cover=True,denali_aes=True)
        base.loader.package(kernel,driver.sources,'Z12')
