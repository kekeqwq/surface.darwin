"""Present the original 26C91 GPT image through XNU's DiskImages RAM interface."""
import json
import os
import sys
import subprocess

import denali_26c91_dual_panel as display
from denali_26c91_dual_panel import rk, loader, require, one, late, sha, PROFILE, ROOT
from denali_26c91_panel_kernel import members
from denali_26c91_disk_kernel import substitute

PROBE = ROOT/'probe'
INITIAL = display.INITIAL
EXTRA = display.EXTRA+(late.EXTRA,)


def sources(end):
    require(sha(late.XNU/'iokit/bsddev/DINetBootHook.cpp') ==
            'b5b8aad2a42659054bb47d334cb9049429111e1db48843725ad6af157684c4c3', 'different image interface')
    out = display.sources(end)
    disk = one(out['DenaliRecoveryDisk.cpp'], 'extern "C" IOService *denali_base_disk(void);', '')
    disk = one(disk, 'static const unsigned char zeros[512]={};', '')
    disk = substitute(disk, 'static IOReturn read(IOMemoryDescriptor *dst,UInt64 block,UInt64 remaining,',
                      'namespace denalisystem {', '}\n'+(PROBE/'denali_ramfile.inc').read_text()+'\n')
    service = one(out['DenaliRecoveryStorage.cpp'], 'static IOService *appleBase;', '')
    service = one(service, 'extern "C" IOService *denali_base_disk(void);',
                  'extern "C" bool denali_ramfile_attach(void);')
    service = substitute(service, '    // bsd_init has finished the primary root,', '    const char *identity=',
                         (PROBE/'denali_image_controller.inc').read_text()+'\n')
    require('DenaliBaseDisk' not in disk and 'appleBase' not in service and
            'DenaliSystemDisk' in disk and 'DenaliRecoveryDisk' in disk and
            'di_root_ramfile(info)' in disk and service.count('denali_ramfile_attach()') == 1 and
            disk.count('reportWriteProtection') == 2 and 'kIOReturnNotWritable' in disk,
            'unexpected storage providers')
    out['DenaliRecoveryDisk.cpp'] = disk
    out['DenaliRecoveryStorage.cpp'] = service
    # The old bits were raised by reads via DenaliBaseDisk. The replacement
    # requires the checked memory extent, authenticated first mount, actual
    # IOHDIXController, RAM submission, and successful image result.
    cpu = one(out['ArmCpu.cpp'], '&0x1b)!=0x1b', '&0x1c8001U)!=0x1c8001U')
    pos = '        case 8:return "PANEL CALL RETURNED";'
    out['ArmCpu.cpp'] = one(cpu, pos, pos+'''
        case 9:return "LOAD APPLE DISK IMAGES";
        case 10:return "FIND IOHDIX";
        case 11:return "ATTACH APPLE RAM IMAGE";
        case 12:return "WAIT FOR IOHDIX";
        case 13:return "MATCH RAM IMAGE VOLUME";''')
    return out


def verify(work):
    report = display.verify(work, generate=sources)
    root = work/(PROFILE+'-fileset')
    metadata = json.loads((root/'kernel.json').read_bytes())
    needed = {'com.apple.driver.DiskImages'+s for s in
              ('', '.KernelBacked', '.RAMBackingStore', '.ReadWriteDiskImage', '.UDIFDiskImage')}
    symbols = set(subprocess.check_output(['xcrun', 'nm', '-gUj', work/PROFILE/'mach.development.bcm2837'],
                                          text=True, timeout=30).splitlines())
    require(needed <= set(metadata['closure']) and not needed.intersection(metadata['personalities_dropped']) and
            {'_di_root_ramfile', '_denali_ramfile_attach', '_denali_system_disk', '_denali_recovery_disk'} <= symbols
            and '_denali_base_disk' not in symbols, 'wrong disk-image collection')
    return report


if __name__ == '__main__':
    os.umask(0o077)
    require(sys.argv[1:] == ['--build'], 'only build the RAM image variant')
    import denali_26c91_ramfile as driver
    work = rk.build(INITIAL, generate=driver.sources, extra_units=EXTRA, tag='z05',
                    storage_inputs=members, denali_gop=True)
    loader.package(work, driver.sources, 'Z05')
