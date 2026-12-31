"""Check IMG_0328 for the display, SAM bus, and the return of load_init_program."""
import json
import mmap

from denali_26c91_recovery_photo import photo
from denali_26c91_mount import KEYS, PROFILE, owner, require, sha, ROOT
from denali_26c91_z05_live import FORMATS, LOG
from denali_protection_evidence import record

IMAGE = ROOT/'build/y91-photo-yP9IwG80/source.HEIC'
OUT = ROOT/'evidence/denali-26c91-z06-live.json'
USB = ROOT/'evidence/denali-26c91-z06-usb.json'
WORK = ROOT/'build/z06-kernel-c6o6u3g_'
KERNEL = WORK/(PROFILE+'-fileset')/'kernel.macho'
DEPLOYMENT = '3789a7d62cabb0bc32fdad5eea263a106fc7688b975de0a2339768bf2d1daa59'


def observed():
    require(sha(USB) == DEPLOYMENT and
            sha(IMAGE) == 'a152af217578d7c263640b398904f815ada83c0d74e4405ff22b6c8b4e308bd1',
            'different Z06 evidence')
    frame = photo(IMAGE, isolate=True)
    spec = json.loads(USB.read_bytes())
    report = json.loads(KERNEL.with_name('verified.json').read_bytes())
    require(frame['words'] == ['d380004e', '00000000', 'ffedb6a4'] and frame['step'] == 237 and
            frame['phase'] == 15 and spec['manual_entries'] == 1 and spec['ejected'] and
            not spec['internal_writes_enabled'] and spec['files_sha256']['EFI/UniXNU/Payloads/Z06Kernel.macho']
            == report['sha256'] == sha(KERNEL), 'unexpected Z06 run')
    with KERNEL.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as b:
        for offset in LOG:
            require(owner(b, offset, b'__TEXT') == 'com.apple.filesystems.apfs' and b[offset-1] == 0 and
                    FORMATS[offset].encode() in b[offset:offset+180].split(bytes(1))[0], 'wrong APFS log entry')
        require(b[0xd3b932:0xd3b93e] == b'Root Volume\0' and b[0xd3b967:0xd3b972] == b'BaseSystem\0',
                'different root labels')
    folder = WORK/PROFILE
    bsd = (folder/'bsd_init.c').read_text()
    hardware = (folder/'NativeLegacyDisplay.cpp').read_text()
    service = (folder/'DenaliRecoveryStorage.cpp').read_text()
    require('bsd_init();\n\td91_note(237, 0);' in (folder/'startup.c').read_text() and
            bsd.index('if (autherr) panic("Denali System authentication failed') <
            bsd.index('denali_base_note(0x8000U)') < bsd.index('int switch_error = denali_pivot_recovery();') <
            bsd.index('native_mobile_graphics_load_probe();') < bsd.index('d91_note(233, 0);') and
            bsd.index('err = VNOP_IOCTL(vp, FSIOC_KERNEL_ROOTAUTH, (caddr_t)1') <
            bsd.index('denali_base_note(0x2000U)') < bsd.index('err = vfs_switch_root(pivot,') <
            bsd.index('denali_base_note(0x4000U)') and 'if (!denali_ramfile_attach())' in service,
            'unexpected root authentication or startup order')
    probe = (folder/'LegacyDisplayProbeSP11.cpp').read_text()
    cpu = (folder/'ArmCpu.cpp').read_text()
    require({'offline-legacy-gop=1','sp11-sam-hid=1','sam-legacy-mouse=1'} <= set(spec['args'].split()) and
            'PE_parse_boot_argn("offline-legacy-gop",&enabled,sizeof(enabled));\n        if(enabled!=1)return false;'
            in hardware and
            'activeLegacyDisplay=display;activeGOPNub=nub;native_legacy_stage=10;' in probe and
            bsd.index('native_legacy_display_late_probe();') < bsd.index('if (native_legacy_stage == 10)') <
            bsd.index('int attached=sp11_sam_service_attach();') < bsd.index('denali_cover_status((unsigned)attached);') <
            bsd.index('if (attached==1) sp11_sam_hid_device_probe();') < bsd.index('d91_note(233, 0);') and
            'denali_init_stage(4);\n    load_init_program(p);\n    denali_init_stage(5);' in bsd and
            'case 5:return "INIT EXEC RETURNED";' in cpu and 'd91_note(240,n);' in cpu,
            'unexpected GOP, input or init markers')
    return {'version':'27.3.1', 'build':'26C91', 'menu':spec['title'], 'deployment_sha256':DEPLOYMENT,
            'kernel_sha256':report['sha256'], 'IMG_0328':frame,
            'manual_transcription':{'header':'S240 INIT EXEC RETURNED IO 0000004E IRQ 00000652 INFO 00000005',
                'apfs':'SEEN 000000FF FOUND 0000009F COUNT 0000005D MEDIA 001DFC61',
                'detail':'BASE 00000001 DEFAULT FFFFFFFF NAMED FFFFFFFF FLAGS 04101001',
                'sectors':'LBA MISS FFFFFFFF SECTORS 00000000 FIRST 00D3B932 SECOND 00D3B967',
                'display':'GOP 00000000 STAGE 0000000A SURFACE 00000000 DT START 00010001',
                'input':'SAM BUS 00000001 PID1 00000005 PROBE 01010001 PM 04000000',
                'log_offsets':[f'{v:08x}' for v in LOG]},
            'found':[k for i,k in enumerate(KEYS) if 0x9f & (1<<i)],
            'apfs_format_offsets_checked':len(LOG), 'iokit_media_flags_hex':'1dfc61',
            'source':'Read-only System cache and Apple DiskImages in RAM, not internal NVMe',
            'system_snapshot_root_mounted_read_only':True, 'system_fsioc_kernel_rootauth_errno':0,
            'diskimages_controller_succeeded':True, 'first_kind':'Root Volume', 'second_kind':'BaseSystem',
            'missing_sector_reported':False, 'basesystem_mount_succeeded':True,
            'basesystem_fsioc_kernel_rootauth_errno':0, 'pivot_completed':True, 'bsd_init_returned':True,
            'mobile_graphics_load_status':0, 'iosurface_load_status':0, 'dt_attached':True,
            'gop_start_option_present':True, 'display_start_succeeded':True,
            'gop_mapping_observed':True, 'sam_bus_attach_result':1, 'key_or_pointer_input_confirmed':False,
            'init_exec_observed':True, 'load_init_program_returned':True,
            'reading':'D3 retains S237. The separate mapped diagnostic row and PID1 field show later S240/5.',
            'limits':'Kernel exec returned. No direct evidence of user instructions or a presented GUI frame yet.',
            'userspace_observed':False, 'disk_utility_observed':False,
            'installer_ui_observed':False, 'internal_media_write':False}


if __name__ == '__main__':
    record(OUT, observed())
