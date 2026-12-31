"""Check the APFS diagnostic offsets manually transcribed from IMG_0320 against Y98."""
import json
import mmap

from denali_26c91_recovery_photo import photo
from denali_26c91_y97_live import FORMATS
from denali_26c91_mount import KEYS, PROFILE, owner, require, sha, ROOT
from denali_protection_evidence import record

IMAGE = ROOT/'build/y91-photo-mdq7oCWh/source.HEIC'
OUT = ROOT/'evidence/denali-26c91-y98-live.json'
USB = ROOT/'evidence/denali-26c91-y98-usb.json'
KERNEL = ROOT/'build/y98-kernel-rs_2sioz'/(PROFILE+'-fileset')/'kernel.macho'
DEPLOYMENT = '6eb7578bdde20bf3d80737f5840f0a97bcb85d093c81c83beb2421b95d803e93'


def observed():
    require(sha(USB) == DEPLOYMENT and
            sha(IMAGE) == '5ea0c9f4cb845dda991ca2cc47a872004cc8bca9b52f8c30bb287b471eab55ef',
            'different Y98 evidence')
    frame = photo(IMAGE, isolate=True)
    spec = json.loads(USB.read_bytes())
    require(frame['words'] == ['d380004e', '01000006', 'ffe4b6ed'] and frame['step'] == 228 and
            spec['ejected'] and not spec['internal_writes_enabled'] and
            spec['files_sha256']['EFI/UniXNU/Payloads/Y98Kernel.macho'] == sha(KERNEL), 'unexpected Y98 run')
    with KERNEL.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as b:
        for offset, match in FORMATS.items():
            require(owner(b, offset, b'__TEXT') == 'com.apple.filesystems.apfs' and b[offset-1] == 0 and
                    match.encode() in b[offset:offset+180].split(bytes(1))[0], 'wrong APFS log entry')
        require(owner(b, 0x047a52fc-4, b'__TEXT_EXEC') == 'com.apple.filesystems.apfs' and
                b'Failed to find the root snapshot' in b[0xd3cc85:0xd3ccba], 'other panic')
    return {'version': '27.3.1', 'build': '26C91', 'menu': spec['title'], 'deployment_sha256': DEPLOYMENT,
            'kernel_sha256': sha(KERNEL), 'IMG_0320': frame,
            'manual_transcription': {'header': 'S228 MOUNT BASESYSTEM IO 0000004E IRQ 000000F4 INFO 01000006',
              'panic': 'CALL 047A52FC FORMAT 00D3CC85', 'apfs': 'SEEN 000000ED FOUND 00000089 COUNT 0000001C MEDIA 0000003B',
              'log_offsets': [f'{v:08x}' for v in FORMATS]},
            'registry_scope': 'All clients of the instrumented OSSymbol lookup, not all DT interfaces.',
            'seen': [k for i, k in enumerate(KEYS) if 0xed & (1<<i)],
            'found': [k for i, k in enumerate(KEYS) if 0x89 & (1<<i)],
            'apfs_format_offsets_checked': len(FORMATS), 'iokit_media_flags_hex': '3b',
            'basesystem_mount_flag_applied': True, 'same_apfs_log_offsets_as_y97': True,
            'root_hash_import_logged': True, 'root_snapshot_lookup_panic': True, 'mountroot_called': True,
            'apfs_reported_missing_default_snapshot': True, 'missing_payload_log_visible': False,
            'root_mount_observed': False, 'pid1_observed': False, 'disk_utility_observed': False,
            'installer_ui_observed': False, 'internal_media_write': False}


if __name__ == '__main__':
    record(OUT, observed())
