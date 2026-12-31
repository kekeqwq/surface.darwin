"""Cross-compile only the future Disk Utility adapter. No loader, media access or deploy action."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import denali_26c91_sysctl as readonly
from denali_26c91_disk_kernel import old, field, one, require, sha, ROOT
from denali_26c91_recovery_kernel import storage
from denali_protection_evidence import record

OUT = ROOT/'evidence/denali-26c91-diskutility-objects.json'
MEDIA_OUT = ROOT/'evidence/denali-26c91-diskutility-media-objects.json'


def samsung_io(src):
    # Preserve controller setup, single-queue serialization and NS1 bounds.
    # A data command uses exactly one private 4 KiB page. All writes set
    # Force Unit Access. A flush carries no data pages or LBA fields.
    src = one(src, '            } else return fail(13,opcode);', '''            } else if (opcode==1) {
                const unsigned blocks=(d12&65535U)+1;
                if (page!=4 || blocks>8 || d10>last+1-blocks ||
                    d12!=(0x40000000U|(blocks-1))) return fail(13,opcode);
            } else if (opcode!=0 || page || d10 || d12) return fail(13,opcode);''')
    src = one(src, '''/* Recovery uses the signed BaseSystem in RAM. The separate internal disk is
 * exposed read-only, even if a client ignores its write-protection property.
 * The command encoder above accepts only the NVMe Read I/O opcode.
 */''', '''/* Writable Samsung provider for Disk Utility. The read-only boot images have
 * separate providers and do not pass through this queue. */''')
    anchor = 'IOReturn denali_recovery_read(uint64_t lba,unsigned sectors,void *out);'
    src = one(src,anchor,'''IOReturn denali_media_write(uint64_t,unsigned,const void *);
IOReturn denali_media_flush(void);
static IOReturn denali_store_request(uint64_t lba,unsigned blocks,const void *in,bool flush) {
    using namespace ssd09;
    if (flush ? (in || blocks || lba) :
            (!in || !blocks || blocks>8 || lba>last || blocks>last+1-lba))
        return kIOReturnBadArgument;
    if (!recovery_gate || !denali_recovery_online()) return kIOReturnNotReady;
    IOLockLock(recovery_gate);
    Host &h=recovery_controller;
    IOReturn result=kIOReturnNotReady;
    if (denali_recovery_online()) {
        bool ok;
        if (flush) {
            ok=h.submit(1,0,1,0,0,0,0);
        } else {
            const uint8_t *bytes=static_cast<const uint8_t *>(in);
            for (unsigned i=0;i<blocks*512;i++) data()[i]=bytes[i];
            barrier();
            ok=h.submit(1,1,1,4,unsigned(lba),0,0x40000000U|(blocks-1));
        }
        if (ok) result=kIOReturnSuccess;
        else {
            __atomic_store_n(&recovery_ready,false,__ATOMIC_RELEASE);
            result=kIOReturnIOError;
        }
    }
    IOLockUnlock(recovery_gate);
    return result;
}
IOReturn denali_media_write(uint64_t lba,unsigned count,const void *in) {
    return denali_store_request(lba,count,in,false);
}
IOReturn denali_media_flush(void) {
    return denali_store_request(0,0,nullptr,true);
}
''' + anchor)
    require(src.count('submit(1,')==3 and src.count('submit(1,1,')==src.count('submit(1,0,')==1 and
            'if (ns!=1 || d11)' in src and 'if (page==4 && (!pair || opcode==2))' in src and
            '!h.identify() || !h.readable_geometry()' in src and 'ssd_load(ep,0)==0xa80b144dU' in src,
            'Samsung namespace or transfer policy changed')
    return src


def provider(src):
    # Only change DenaliRecoveryDisk. The System snapshot cache and Apple
    # BaseSystem adapter must stay byte-for-byte identical.
    split = src.index('extern "C" IOService *denali_recovery_disk(void) {')
    disk, rest = src[:split],src[split:]
    disk = one(disk,'/* Read-only Samsung NS1', '/* Disk Utility Samsung NS1')
    pos = 'extern "C" bool denali_recovery_online(void);'
    disk = one(disk,pos,pos+'''
extern "C" IOReturn denali_media_write(uint64_t,unsigned,const void *);
extern "C" IOReturn denali_media_flush(void);''')
    disk = one(disk,'("Recovery read only")','("Internal Samsung NS1")')
    disk = one(disk,'*ro=true;', '*ro=false;')
    disk = one(disk,'return denali_recovery_online() ? kIOReturnSuccess : kIOReturnNotReady;',
               'return denali_media_flush();')
    # APFS partition/erase uses ordinary writes. A device-level NVMe
    # Format NVM request is deliberately unsupported.
    disk = one(disk,'doFormatMedia(UInt64) override { return kIOReturnNotWritable; }',
               'doFormatMedia(UInt64) override { return kIOReturnUnsupported; }')
    disk = one(disk,'    if (buffer->getDirection()!=kIODirectionIn) return kIOReturnNotWritable;', '''    const IODirection direction=buffer->getDirection();
    if (direction!=kIODirectionIn && direction!=kIODirectionOut) return kIOReturnBadArgument;''')
    disk = one(disk,'''        status=denali_recovery_read(block,n,page);
        if (status!=kIOReturnSuccess) break;
        const IOByteCount copied=buffer->writeBytes(done,page,n*512);
        done+=copied;
        if (copied!=n*512) { status=kIOReturnUnderrun; break; }''', '''        if (direction==kIODirectionOut) {
            if (buffer->readBytes(done,page,n*512)!=n*512) { status=kIOReturnUnderrun; break; }
            status=denali_media_write(block,n,page);
            if (status!=kIOReturnSuccess) break;
            done+=n*512;
        } else {
            status=denali_recovery_read(block,n,page);
            if (status!=kIOReturnSuccess) break;
            const IOByteCount copied=buffer->writeBytes(done,page,n*512);
            done+=copied;
            if (copied!=n*512) { status=kIOReturnUnderrun; break; }
        }''')
    require('count>sectors-block' in disk and '2000409264ULL' in disk and '*ro=true' in rest and
            'denali_media_write' not in rest and 'denali_media_flush' not in rest and
            disk.count('completion->action(')==1, 'unexpected writable provider')
    return disk+rest


def with_storage_writes(sources):
    # Start with a copy so that callers retaining the read-only inputs never
    # receive a writable adapter as a side effect.
    cpu = samsung_io(sources['ArmCpu.cpp'])
    original = sources['DenaliRecoveryDisk.cpp']
    device = provider(original)
    suffix = 'extern "C" IOService *denali_recovery_disk(void) {'
    require(device.partition(suffix)[2] == original.partition(suffix)[2] and
            'reportWriteProtection(bool *ro) override { *ro=false;' in device and
            'doSynchronize(UInt64,UInt64,IOOptionBits) override { return doSynchronizeCache(); }' in device and
            'return denali_media_flush();' in device, 'unexpected changes outside Samsung provider')
    return sources | {'ArmCpu.cpp':cpu, 'DenaliRecoveryDisk.cpp':device}


def qualify(*, identity=False):
    extra = {}
    if identity:
        import denali_26c91_media_identity as media
        inputs = media.sources(media.base.INITIAL)
        manifest = json.loads(media.REPORT.read_bytes())
        built = json.loads((ROOT/'evidence/denali-26c91-z12-build.json').read_bytes())
        require(built['media_object_report_sha256']==sha(media.REPORT) and
                manifest['observer_sha256']==sha(media.OBSERVER) and
                all(hashlib.sha256(inputs[name].encode()).hexdigest()==digest
                    for name,digest in manifest['source_sha256'].items()), 'different Z12 inputs')
        extra = {'read_only_baseline':'Z12','source_receipt_sha256':sha(media.REPORT),
                 'observer_sha256':sha(media.OBSERVER),'expected_access_if_writable':2}
    else:
        inputs = readonly.sources(readonly.INITIAL)
    sources = with_storage_writes(inputs)
    cpu = sources['ArmCpu.cpp']
    device = sources['DenaliRecoveryDisk.cpp']
    env = dict(field.runtime.environment(), ZERO_AR_DATE='1')
    with tempfile.TemporaryDirectory(prefix='ns1-objects-', dir=ROOT/'build') as d:
        directory = Path(d)
        disk, service = directory/'DenaliRecoveryDisk.cpp', directory/'DenaliRecoveryStorage.cpp'
        disk.write_text(device)
        service.write_text(sources[service.name])
        (directory/'ArmCpu.cpp').write_text(cpu)
        old.archive(directory,env)
        _, block, registry = storage(directory,env,disk_source=disk,service_source=service)
        def names(obj, flags):
            return set(subprocess.check_output(['xcrun','nm',flags,obj],text=True,timeout=10).splitlines())
        functions = {'_denali_recovery_read', '_denali_media_write', '_denali_media_flush'}
        require(functions <= names(directory/'ArmCpu.o','-gjU') and
                functions <= names(block,'-uj'), 'unpaired storage calls')
        if identity:
            require('_denali_samsung_media' in names(registry,'-gjU') and
                    '_denali_samsung_media' in names(directory/'ArmCpu.o','-uj') and
                    not {'_denali_media_write','_denali_media_flush'} & names(registry,'-uj') and
                    sha(service)==manifest['source_sha256'][service.name] and
                    device.index('setProperty(kIOPropertyDeviceCharacteristicsKey,device);') <
                    device.index('registerService();'), 'identity or observer linkage changed')
            extra['service_source_sha256'] = sha(service)
        return extra | {'build':'26C91','version':'27.3.1', 'target':'Samsung NVMe NS1, 2000409264 sectors',
                'arm_cpu_source_sha256':sha(directory/'ArmCpu.cpp'), 'block_source_sha256':sha(disk),
                'io_transfer_bytes_max':4096, 'writes_force_unit_access':True, 'explicit_flush':True,
                'nvme_format_command':False, 'system_image_providers_unchanged':True,
                'symbols_checked':sorted(functions), 'cross_compiled':True,
                'linked_into_boot_image':False, 'deployed':False, 'hardware_verified':False,
                'accessed_internal_disk':False, 'disk_utility_erase_observed':False}


if __name__=='__main__':
    os.umask(0o077)
    require(sys.argv[1:] in (['--compile-objects'],['--compile-media-objects']), 'cross-compile objects only')
    identity = sys.argv[1]=='--compile-media-objects'
    record(MEDIA_OUT if identity else OUT,qualify(identity=identity))
