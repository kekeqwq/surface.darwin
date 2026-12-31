"""Check the APFS diagnostic offsets manually transcribed from IMG_0322 against Z00."""
import json
import mmap

from denali_26c91_recovery_photo import photo
from denali_26c91_y97_live import FORMATS as EARLIER
from denali_26c91_mount import KEYS, PROFILE, owner, require, sha, ROOT
from denali_protection_evidence import record

IMAGE = ROOT/'build/y91-photo-MXlJRKID/source.HEIC'
OUT = ROOT/'evidence/denali-26c91-z00-live.json'
USB = ROOT/'evidence/denali-26c91-z00-usb.json'
KERNEL = ROOT/'build/z00-kernel-r7ofv4_i'/(PROFILE+'-fileset')/'kernel.macho'
DEPLOYMENT = 'ea2d1c0c5a5a3035adeb8d978f0eac0a326cec713f03fc1b16ebe984b2f96833'


FORMATS = {
    0xd280c0: 'Caching container info for external media',
    **{k: v for k, v in EARLIER.items() if k != 0xd3f91b},
}


def observed():
    require(sha(USB) == DEPLOYMENT and
            sha(IMAGE) == '0ed802ca7c4706a921b942e4e822864e23cc596b753aa8911f0dff461b6fc918',
            'different Z00 evidence')
    frame = photo(IMAGE, isolate=True, local=True)
    spec = json.loads(USB.read_bytes())
    require(frame['words'] == ['d380004e', '01000006', 'ffe4b6ed'] and frame['step'] == 228 and
            spec['ejected'] and not spec['internal_writes_enabled'] and
            spec['files_sha256']['EFI/UniXNU/Payloads/Z00Kernel.macho'] == sha(KERNEL), 'unexpected Z00 run')
    with KERNEL.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as b:
        for offset, match in FORMATS.items():
            require(owner(b, offset, b'__TEXT') == 'com.apple.filesystems.apfs' and b[offset-1] == 0 and
                    match.encode() in b[offset:offset+180].split(bytes(1))[0], 'wrong APFS log entry')
        require(owner(b, 0x047a52fc-4, b'__TEXT_EXEC') == 'com.apple.filesystems.apfs' and
                b'Failed to find the root snapshot' in b[0xd3cc85:0xd3ccba], 'other panic')
    return {'version': '27.3.1', 'build': '26C91', 'menu': spec['title'], 'deployment_sha256': DEPLOYMENT,
            'kernel_sha256': sha(KERNEL), 'IMG_0322': frame,
            'manual_transcription': {'header': 'S228 MOUNT BASESYSTEM IO 0000004E IRQ 000000F7 INFO 01000006',
              'panic': 'CALL 047A52FC FORMAT 00D3CC85', 'apfs': 'SEEN 000000ED FOUND 00000089 COUNT 0000001B MEDIA 0000003B',
              'detail': 'BASE 00000000 DEFAULT 00000002 NAMED 00000002 FLAGS 04101001',
              'log_offsets': [f'{v:08x}' for v in FORMATS]},
            'registry_scope': 'All clients of the instrumented OSSymbol lookup, not all DT interfaces.',
            'seen': [k for i, k in enumerate(KEYS) if 0xed & (1<<i)],
            'found': [k for i, k in enumerate(KEYS) if 0x89 & (1<<i)],
            'apfs_format_offsets_checked': len(FORMATS), 'iokit_media_flags_hex': '3b',
            'basesystem_mount_flag_applied': True, 'same_apfs_log_offsets_as_y97': False,
            'last_root_hash_import_basesystem': 0, 'default_snapshot_errno': 2, 'named_snapshot_errno': 2,
            'pre_mount_vfs_flags_hex': '04101001', 'readonly': True, 'mnt_rootfs_before_mount': False,
            'root_hash_import_logged': True, 'root_snapshot_lookup_panic': True, 'mountroot_log_visible': False,
            'vfs_mount_volume_path': True, 'volume_mount_returned_success': False,
            'apfs_reported_missing_default_snapshot': True, 'missing_payload_log_visible': False,
            'root_mount_observed': False, 'pid1_observed': False, 'disk_utility_observed': False,
            'installer_ui_observed': False, 'internal_media_write': False}


if __name__ == '__main__':
    record(OUT, observed())
