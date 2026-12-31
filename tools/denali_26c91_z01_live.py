"""Check the APFS diagnostic offsets manually transcribed from IMG_0323 against Z01."""
import json
import mmap

from denali_26c91_recovery_photo import photo
from denali_26c91_y97_live import FORMATS as EARLIER
from denali_26c91_mount import KEYS, PROFILE, owner, require, sha, ROOT
from denali_protection_evidence import record

IMAGE = ROOT/'build/y91-photo-O7RgSxRr/source.HEIC'
OUT = ROOT/'evidence/denali-26c91-z01-live.json'
USB = ROOT/'evidence/denali-26c91-z01-usb.json'
KERNEL = ROOT/'build/z01-kernel-sn16ruwb'/(PROFILE+'-fileset')/'kernel.macho'
DEPLOYMENT = '4be61e0edb6800653cb4bcc2ef16c3732073ba973554f59f4d6862a8322b70d4'


FORMATS = {
    0xd5e564: 'stable checkpoint indices', 0xd280c0: 'Caching container info for external media',
    **{k: v for k, v in EARLIER.items() if k not in (0xd3f91b, 0xd2b949, 0xd5e564)},
}


def observed():
    require(sha(USB) == DEPLOYMENT and
            sha(IMAGE) == '416dd77346cf5d42bdf2f43466f14cea31c4849ec77d03f4396adc36e5009d09',
            'different Z01 evidence')
    frame = photo(IMAGE, isolate=True, local=True, cropped_phase=True)
    require(frame['phase'] is None and frame['visible_green_phase_tiles'] == 3, 'cropped phase')
    spec = json.loads(USB.read_bytes())
    require(frame['words'] == ['d380004e', '01000006', 'ffe4b6ed'] and frame['step'] == 228 and
            spec['ejected'] and not spec['internal_writes_enabled'] and
            spec['files_sha256']['EFI/UniXNU/Payloads/Z01Kernel.macho'] == sha(KERNEL), 'unexpected Z01 run')
    with KERNEL.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as b:
        for offset, match in FORMATS.items():
            require(owner(b, offset, b'__TEXT') == 'com.apple.filesystems.apfs' and b[offset-1] == 0 and
                    match.encode() in b[offset:offset+180].split(bytes(1))[0], 'wrong APFS log entry')
        require(owner(b, 0x047a52fc-4, b'__TEXT_EXEC') == 'com.apple.filesystems.apfs' and
                b'Failed to find the root snapshot' in b[0xd3cc85:0xd3ccba], 'other panic')
    return {'version': '27.3.1', 'build': '26C91', 'menu': spec['title'], 'deployment_sha256': DEPLOYMENT,
            'kernel_sha256': sha(KERNEL), 'IMG_0323': frame,
            'manual_transcription': {'header': 'S228 MOUNT BASESYSTEM IO 0000004E IRQ 000000FA INFO 01000006',
              'panic': 'CALL 047A52FC FORMAT 00D3CC85', 'apfs': 'SEEN 000000ED FOUND 00000089 COUNT 0000001A MEDIA 000000BB',
              'detail': 'BASE 00000000 DEFAULT 00000002 NAMED 00000002 FLAGS 04101001',
              'log_offsets': [f'{v:08x}' for v in FORMATS]},
            'registry_scope': 'All clients of the instrumented OSSymbol lookup, not all DT interfaces.',
            'seen': [k for i, k in enumerate(KEYS) if 0xed & (1<<i)],
            'found': [k for i, k in enumerate(KEYS) if 0x89 & (1<<i)],
            'apfs_format_offsets_checked': len(FORMATS), 'iokit_media_flags_hex': 'bb',
            'root_device_deferred': True,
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
