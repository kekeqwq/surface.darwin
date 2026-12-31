"""Check the APFS diagnostic offsets manually transcribed from IMG_0321 against Y99."""
import json
import mmap

from denali_26c91_recovery_photo import photo
from denali_26c91_y97_live import FORMATS as EARLIER
from denali_26c91_mount import KEYS, PROFILE, owner, require, sha, ROOT
from denali_protection_evidence import record

IMAGE = ROOT/'build/y91-photo-EJrD2669/source.HEIC'
OUT = ROOT/'evidence/denali-26c91-y99-live.json'
USB = ROOT/'evidence/denali-26c91-y99-usb.json'
KERNEL = ROOT/'build/y99-kernel-or8x07i4'/(PROFILE+'-fileset')/'kernel.macho'
DEPLOYMENT = '20f6d562fdf6aef606afb292f0bcb0d159de93443ba1aa73d0dd1c7276f9cf71'


FORMATS = {
    0xd280c0: 'Caching container info for external media',
    0xd44e29: 'done registering sysctls.',
    **{k: v for k, v in EARLIER.items() if k not in (0xd2b949, 0xd3f91b)},
}


def observed():
    require(sha(USB) == DEPLOYMENT and
            sha(IMAGE) == '277cfee08767e9f4939a05537cbba933642d1d8c41c13a835153c1590b4edba1',
            'different Y99 evidence')
    frame = photo(IMAGE, isolate=True)
    spec = json.loads(USB.read_bytes())
    require(frame['words'] == ['d380004e', '01000003', 'ffe4f5ec'] and frame['step'] == 228 and
            spec['ejected'] and not spec['internal_writes_enabled'] and
            spec['files_sha256']['EFI/UniXNU/Payloads/Y99Kernel.macho'] == sha(KERNEL), 'unexpected Y99 run')
    with KERNEL.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as b:
        for offset, match in FORMATS.items():
            require(owner(b, offset, b'__TEXT') == 'com.apple.filesystems.apfs' and b[offset-1] == 0 and
                    match.encode() in b[offset:offset+180].split(bytes(1))[0], 'wrong APFS log entry')
        require(owner(b, 0x047a52fc-4, b'__TEXT_EXEC') == 'com.apple.filesystems.apfs' and
                b'Failed to find the root snapshot' in b[0xd3cc85:0xd3ccba], 'other panic')
    return {'version': '27.3.1', 'build': '26C91', 'menu': spec['title'], 'deployment_sha256': DEPLOYMENT,
            'kernel_sha256': sha(KERNEL), 'IMG_0321': frame,
            'manual_transcription': {'header': 'S228 MOUNT BASESYSTEM IO 0000004E IRQ 000000F5 INFO 01000003',
              'panic': 'CALL 047A52FC FORMAT 00D3CC85', 'apfs': 'SEEN 000000ED FOUND 00000089 COUNT 0000001A MEDIA 0000003B',
              'log_offsets': [f'{v:08x}' for v in FORMATS]},
            'registry_scope': 'All clients of the instrumented OSSymbol lookup, not all DT interfaces.',
            'seen': [k for i, k in enumerate(KEYS) if 0xed & (1<<i)],
            'found': [k for i, k in enumerate(KEYS) if 0x89 & (1<<i)],
            'apfs_format_offsets_checked': len(FORMATS), 'iokit_media_flags_hex': '3b',
            'basesystem_mount_flag_applied': True, 'same_apfs_log_offsets_as_y97': False,
            'root_hash_import_logged': True, 'root_snapshot_lookup_panic': True, 'mountroot_log_visible': False,
            'vfs_mount_volume_path': True, 'volume_mount_returned_success': False,
            'apfs_reported_missing_default_snapshot': True, 'missing_payload_log_visible': False,
            'root_mount_observed': False, 'pid1_observed': False, 'disk_utility_observed': False,
            'installer_ui_observed': False, 'internal_media_write': False}


if __name__ == '__main__':
    record(OUT, observed())
