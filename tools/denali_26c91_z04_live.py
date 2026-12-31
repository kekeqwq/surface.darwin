"""Tie the second root-mount error to the photos and the exact Z04 build."""
import json
import mmap

from denali_26c91_recovery_photo import photo
from denali_26c91_mount import PROFILE, owner, require, sha, ROOT
from denali_26c91_z03_live import FORMATS as PRIMARY, symbol
from denali_26c91_y97_live import FORMATS as RECOVERY
from denali_protection_evidence import record

IMAGE = ROOT/'build/y91-photo-mhCq4eBs/source.HEIC'
OUT = ROOT/'evidence/denali-26c91-z04-live.json'
USB = ROOT/'evidence/denali-26c91-z04-usb.json'
WORK = ROOT/'build/z04-kernel-wh2bgjxb'
KERNEL = WORK/(PROFILE+'-fileset')/'kernel.macho'
DEPLOYMENT = '2452ae1d9daf78762c3e32498543acffdf91f81f002c6886b8d6d7f1aa773551'
FORMATS = PRIMARY | RECOVERY | {
    0xd2d1d8: 'Using %u buffers with size', 0xd5d6b5: 'probe of external device',
    0xd5d6fb: 'Marking container for reconciliation', 0xd280c0: 'Caching container info for external media',
}
LOG = [0xd45f91, 0xd3c09b, 0xd3b991, 0xd2d1d8, 0xd1e63a, 0xd1e6c3, 0xd5dcaf,
       0xd5d6b5, 0xd5d6fb, 0xd5e456, 0xd5e564, 0xd280c0, 0xd27404, 0xd3c790]


def observed():
    require(sha(USB) == DEPLOYMENT and
            sha(IMAGE) == 'c0dd842505c1a09fb209b503d23527e01ad185ead080e16f76c2e38086a01b15',
            'different Z04 evidence')
    frame = photo(IMAGE, isolate=True)
    spec = json.loads(USB.read_bytes())
    report = json.loads(KERNEL.with_name('verified.json').read_bytes())
    require(frame['words'] == ['d380004e', '00000010', 'fff96397'] and frame['step'] == 249 and
            frame['phase'] == 15 and spec['manual_entries'] == 1 and spec['ejected'] and
            not spec['internal_writes_enabled'] and spec['files_sha256']['EFI/UniXNU/Payloads/Z04Kernel.macho']
            == report['sha256'] == sha(KERNEL), 'unexpected Z04 run')
    with KERNEL.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as b:
        for offset in LOG:
            require(owner(b, offset, b'__TEXT') == 'com.apple.filesystems.apfs' and b[offset-1] == 0 and
                    FORMATS[offset].encode() in b[offset:offset+180].split(bytes(1))[0], 'wrong APFS log entry')
        require(b[0x2787e9:0x2787e9+50].startswith(b'Denali BaseSystem pivot failed %d') and
                symbol(WORK/PROFILE/'mach.development.map', report['text_delta'], 0x04eba754-4)
                == ('_bsd_init', 3912) and b[0xd3b932:0xd3b93e] == b'Root Volume\0', 'other stop location')
    bsd = (WORK/PROFILE/'bsd_init.c').read_text()
    service = (WORK/PROFILE/'DenaliRecoveryStorage.cpp').read_text()
    require(bsd.index('if (autherr) panic("Denali System authentication failed') <
            bsd.index('denali_base_note(0x8000U)') < bsd.index('int switch_error = denali_pivot_recovery();') <
            bsd.index('native_mobile_graphics_load_probe();') and
            service.index('int denali_recovery_name(char *dest') < service.index('appleBase=denali_base_disk();')
            < service.index('appleBase->waitQuiet(') < service.index('denali_base_note(0x40000U);'),
            'unexpected mount order')
    return {'version': '27.3.1', 'build': '26C91', 'menu': spec['title'], 'deployment_sha256': DEPLOYMENT,
            'kernel_sha256': report['sha256'], 'IMG_0326': frame,
            'manual_transcription': {'header': 'S249 ROOT MOUNT ERROR IO 0000004E IRQ 0000019F INFO 00000010',
                'panic': 'CALL 04EBA754 FORMAT 002787E9',
                'apfs': 'SEEN 000000FD FOUND 0000009D COUNT 00000051 MEDIA 00049C3B',
                'detail': 'BASE 00000000 DEFAULT FFFFFFFF NAMED FFFFFFFF FLAGS 04101001',
                'sectors': 'LBA MISS FFFFFFFF SECTORS 00000000 FIRST 00D3B932 SECOND FFFFFFFF',
                'display': 'GOP FFFFFFFF STAGE 00000000 SURFACE FFFFFFFF DT START 00000000',
                'log_offsets': [f'{v:08x}' for v in LOG]},
            'apfs_format_offsets_checked': len(LOG), 'iokit_media_flags_hex': '49c3b',
            'system_snapshot_root_mounted_read_only': True, 'system_fsioc_kernel_rootauth_errno': 0,
            'media_quiet_completed': True, 'matched_recovery_after_auth': True,
            'first_kind': 'Root Volume', 'second_kind_logged': False, 'vfs_is_basesystem_observed': False,
            'missing_sector_reported': False, 'basesystem_mount_entered_apfs': True,
            'last_container_check': 'check_rootmount_qualification returned false',
            'basesystem_mount_errno': 16, 'errno_name': 'EBUSY', 'basesystem_mount_succeeded': False,
            'basesystem_rootauth_attempted': False, 'pivot_completed': False, 'display_called': False,
            'pid1_observed': False, 'disk_utility_observed': False, 'installer_ui_observed': False,
            'internal_media_write': False}


if __name__ == '__main__':
    record(OUT, observed())
