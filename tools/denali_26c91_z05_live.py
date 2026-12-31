"""Check IMG_0327 against the deployed Apple DiskImages and GOP build."""
import json
import mmap

from denali_26c91_recovery_photo import photo
from denali_26c91_mount import KEYS, PROFILE, owner, require, sha, ROOT
from denali_26c91_z04_live import FORMATS as PREVIOUS
from denali_protection_evidence import record

IMAGE = ROOT/'build/y91-photo-vfM96V94/source.HEIC'
OUT = ROOT/'evidence/denali-26c91-z05-live.json'
USB = ROOT/'evidence/denali-26c91-z05-usb.json'
WORK = ROOT/'build/z05-kernel-dmm0kgyz'
KERNEL = WORK/(PROFILE+'-fileset')/'kernel.macho'
DEPLOYMENT = '1e36bfad536edfb007d0761e9219cbfbb983029511a8d2adaec53fa89fbfcf86'
FORMATS = PREVIOUS | {0xd14b6b: 'is not in a volume group'}
LOG = [0xd5e456, 0xd5e564, 0xd47823, 0xd27fd9, 0xd3c09b, 0xd3b991, 0xd3bba5,
       0xd45f91, 0xd3dde5, 0xd3dbdf, 0xd14b6b, 0xd45f91, 0xd3c09b, 0xd3b991]


def observed():
    require(sha(USB) == DEPLOYMENT and
            sha(IMAGE) == '63aaf3dc5793c7b5068303c4657d5b0384daf3945bd7e4fcc9d05e0318566fb0',
            'different Z05 evidence')
    frame = photo(IMAGE, isolate=True)
    spec = json.loads(USB.read_bytes())
    report = json.loads(KERNEL.with_name('verified.json').read_bytes())
    require(frame['words'] == ['d380004e', '00000000', 'ffedb6a4'] and frame['step'] == 237 and
            frame['phase'] == 15 and spec['manual_entries'] == 1 and spec['ejected'] and
            not spec['internal_writes_enabled'] and spec['files_sha256']['EFI/UniXNU/Payloads/Z05Kernel.macho']
            == report['sha256'] == sha(KERNEL), 'unexpected Z05 run')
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
    require('offline-legacy-gop=' not in spec['args'] and
            'PE_parse_boot_argn("offline-legacy-gop",&enabled,sizeof(enabled));\n        if(enabled!=1)return false;'
            in hardware, 'unexpected hardware gate')
    return {'version':'27.3.1', 'build':'26C91', 'menu':spec['title'], 'deployment_sha256':DEPLOYMENT,
            'kernel_sha256':report['sha256'], 'IMG_0327':frame,
            'manual_transcription':{'header':'S237 BSD INIT COMPLETE IO 0000004E IRQ 000002ED INFO 00000000',
                'apfs':'SEEN 000000FF FOUND 0000009F COUNT 0000005D MEDIA 001CFC61',
                'detail':'BASE 00000001 DEFAULT FFFFFFFF NAMED FFFFFFFF FLAGS 04101001',
                'sectors':'LBA MISS FFFFFFFF SECTORS 00000000 FIRST 00D3B932 SECOND 00D3B967',
                'display':'GOP 00000000 STAGE 00000008 SURFACE 00000000 DT START 00010000',
                'log_offsets':[f'{v:08x}' for v in LOG]},
            'found':[k for i,k in enumerate(KEYS) if 0x9f & (1<<i)],
            'apfs_format_offsets_checked':len(LOG), 'iokit_media_flags_hex':'1cfc61',
            'source':'Read-only System cache and Apple DiskImages in RAM, not internal NVMe',
            'system_snapshot_root_mounted_read_only':True, 'system_fsioc_kernel_rootauth_errno':0,
            'diskimages_controller_succeeded':True, 'first_kind':'Root Volume', 'second_kind':'BaseSystem',
            'missing_sector_reported':False, 'basesystem_mount_succeeded':True,
            'basesystem_fsioc_kernel_rootauth_errno':0, 'pivot_completed':True, 'bsd_init_returned':True,
            'mobile_graphics_load_status':0, 'iosurface_load_status':0, 'dt_attached':True,
            'gop_start_option_present':False, 'display_start_succeeded':False,
            'init_exec_observed':False, 'userspace_observed':False, 'disk_utility_observed':False,
            'installer_ui_observed':False, 'internal_media_write':False}


if __name__ == '__main__':
    record(OUT, observed())
