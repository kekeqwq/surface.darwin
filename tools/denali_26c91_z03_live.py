"""Verify IMG_0325 against the deployed two-volume Z03 kernel, retaining no raw screen image."""
import json
import mmap

from denali_26c91_recovery_photo import photo
from denali_26c91_mount import KEYS, PROFILE, owner, require, sha, ROOT
from denali_26c91_y92_live import symbol
from denali_protection_evidence import record

IMAGE = ROOT/'build/y91-photo-JfXVtHlo/source.HEIC'
OUT = ROOT/'evidence/denali-26c91-z03-live.json'
USB = ROOT/'evidence/denali-26c91-z03-usb.json'
WORK = ROOT/'build/z03-kernel-pds5qk4e'
KERNEL = WORK/(PROFILE+'-fileset')/'kernel.macho'
DEPLOYMENT = '0edf6fe8db3864a4b064e52d1e33a6e0eb6b308645a90eb4a058c8410c4c0960'

# Only the D3 packet has a CRC. These ordered log offsets were read by eye.
FORMATS = {
    0xd2b9b7: 'nx_get_volume_group', 0xd3c09b: 'kext with internal build',
    0xd3b991: 'root hash authentication', 0xd3bba5: 'successfully validated on-disk root hash',
    0xd3dbdf: 'setting dev block size', 0xd3dde5: 'block count',
    0xd3df1b: 'apfs mounted RO and is the system volume of a volume group and mounted as the root fs',
    0xd46a25: 'Created the shadow_fs_root tree', 0xd14bed: 'Set volume (role',
    0xd45f91: 'requested by:', 0xd27404: 'check_rootmount_qualification() returned false',
    0xd3c790: 'unable to root from devvp',
}
LOG = [0xd2b9b7, 0xd3c09b, 0xd3b991, 0xd3bba5, 0xd3dbdf, 0xd3dde5, 0xd3df1b,
       0xd46a25, 0xd14bed, 0xd45f91, 0xd3c09b, 0xd3b991, 0xd27404, 0xd3c790]


def observed():
    require(sha(USB) == DEPLOYMENT and
            sha(IMAGE) == 'c8d0ad5aa953531718ec355b58451c1871b8759a04183c2edb6b8a922a31a1c8',
            'different Z03 evidence')
    frame = photo(IMAGE, isolate=True)
    spec = json.loads(USB.read_bytes())
    report = json.loads(KERNEL.with_name('verified.json').read_bytes())
    require(frame['words'] == ['d380004e', '00000010', 'fff96397'] and frame['step'] == 249 and
            frame['phase'] == 15 and spec['manual_entries'] == 1 and spec['ejected'] and
            not spec['internal_writes_enabled'] and spec['files_sha256']['EFI/UniXNU/Payloads/Z03Kernel.macho']
            == report['sha256'] == sha(KERNEL), 'unexpected Z03 run')
    with KERNEL.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as b:
        for offset in LOG:
            require(owner(b, offset, b'__TEXT') == 'com.apple.filesystems.apfs' and b[offset-1] == 0 and
                    FORMATS[offset].encode() in b[offset:offset+180].split(bytes(1))[0], 'wrong APFS log entry')
        require(b[0x278245:0x278245+50].startswith(b'Denali BaseSystem pivot failed %d') and
                symbol(WORK/PROFILE/'mach.development.map', report['text_delta'], 0x04eba6cc-4)
                == ('_bsd_init', 3824), 'other stop location')
    bsd = (WORK/PROFILE/'bsd_init.c').read_text()
    require(bsd.index('if (autherr) panic("Denali System authentication failed') <
            bsd.index('denali_base_note(0x8000U)') < bsd.index('int switch_error = denali_pivot_recovery();') and
            bsd.index('denali_base_note(0x400U);') < bsd.index('err = kernel_mount("apfs"') <
            bsd.index('denali_base_mounted((unsigned)dev);'), 'unexpected checkpoint order')
    return {'version': '27.3.1', 'build': '26C91', 'menu': spec['title'], 'deployment_sha256': DEPLOYMENT,
            'kernel_sha256': report['sha256'], 'IMG_0325': frame,
            'manual_transcription': {'header': 'S249 ROOT MOUNT ERROR IO 0000004E IRQ 0000018A INFO 00000010',
                'panic': 'CALL 04EBA6CC FORMAT 00278245',
                'apfs': 'SEEN 000000FD FOUND 0000009D COUNT 00000051 MEDIA 00009C3B',
                'detail': 'BASE 00000000 DEFAULT FFFFFFFF NAMED FFFFFFFF FLAGS 04101001',
                'sectors': 'LBA MISS FFFFFFFF SECTORS 00000000', 'log_offsets': [f'{v:08x}' for v in LOG]},
            'seen': [k for i, k in enumerate(KEYS) if 0xfd & (1<<i)],
            'found': [k for i, k in enumerate(KEYS) if 0x9d & (1<<i)],
            'apfs_format_offsets_checked': len(LOG), 'iokit_media_flags_hex': '9c3b',
            'source': 'Apple installer snapshot on read-only memory cache, not the internal SSD',
            'system_snapshot_root_mounted_read_only': True, 'on_disk_root_hash_validated': True,
            'system_fsioc_kernel_rootauth_errno': 0, 'missing_sector_reported': False,
            'basesystem_device_matched': True, 'basesystem_mount_entered_apfs': True,
            'last_container_check': 'check_rootmount_qualification returned false',
            'basesystem_mount_errno': 16, 'errno_name': 'EBUSY', 'basesystem_mount_succeeded': False,
            'basesystem_rootauth_attempted': False, 'pivot_completed': False, 'pid1_observed': False,
            'disk_utility_observed': False, 'installer_ui_observed': False, 'internal_media_write': False}


if __name__ == '__main__':
    record(OUT, observed())
