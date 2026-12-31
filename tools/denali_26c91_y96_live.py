"""Check the APFS diagnostic offsets manually transcribed from IMG_0318 against Y96."""
import json
import mmap

from denali_26c91_recovery_photo import photo
from denali_26c91_mount import KEYS, PROFILE, owner, require, sha, ROOT
from denali_protection_evidence import record

IMAGE = ROOT/'build/y91-photo-n2qxRMYD/source.HEIC'
OUT = ROOT/'evidence/denali-26c91-y96-live.json'
USB = ROOT/'evidence/denali-26c91-y96-usb.json'
KERNEL = ROOT/'build/y96-kernel-8yk1838p'/(PROFILE+'-fileset')/'kernel.macho'
DEPLOYMENT = 'da595e64f442ab8977ec5ec91b43a35c7d21783888ac65bba0a61ef7412b45e1'
FORMATS = {
    0x00d2802a: 'apfs_extract_root_hash_and_manifest failed', 0x00d2b949: 'Volume not mounted',
    0x00d3f91b: 'apfs: mountroot called!', 0x00d1e63a: 'device accelerated crypto', 0x00d1e6c3: 'device_handle block size',
    0x00d5dcaf: 'initializing cache', 0x00d5d72c: 'sanity checking',
    0x00d5e456: 'checkpoint search',
    0x00d5e564: 'stable checkpoint indices', 0x00d47823: 'No ER state object',
    0x00d225e2: 'failed to get root-snapshot-name', 0x00d3d623: 'failed to retrieve default root snapshot xid',
    0x00d3d6fc: 'global payload bytes pointer is NULL', 0x00d3cbd5: 'failed to find named root snapshot',
}


def observed():
    require(sha(USB) == DEPLOYMENT and
            sha(IMAGE) == 'df0d13cd57a88bb95662a48cce509ea3c2dea18eda0192a341170bd00860bd57',
            'different Y96 evidence')
    frame = photo(IMAGE, isolate=True)
    spec = json.loads(USB.read_bytes())
    require(frame['words'] == ['d380004e', '01000005', 'ffe4780d'] and frame['step'] == 228 and
            spec['ejected'] and not spec['internal_writes_enabled'] and
            spec['files_sha256']['EFI/UniXNU/Payloads/Y96Kernel.macho'] == sha(KERNEL), 'unexpected Y96 run')
    with KERNEL.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as b:
        for offset, match in FORMATS.items():
            require(owner(b, offset, b'__TEXT') == 'com.apple.filesystems.apfs' and b[offset-1] == 0 and
                    match.encode() in b[offset:offset+180].split(bytes(1))[0], 'wrong APFS log entry')
        require(owner(b, 0x047a5258-4, b'__TEXT_EXEC') == 'com.apple.filesystems.apfs' and
                b'global payload bytes pointer is NULL' in b[0xd3cc0c:0xd3cc40], 'other panic')
    return {'version': '27.3.1', 'build': '26C91', 'menu': spec['title'], 'deployment_sha256': DEPLOYMENT,
            'kernel_sha256': sha(KERNEL), 'IMG_0318': frame,
            'manual_transcription': {'header': 'S228 MOUNT BASESYSTEM IO 0000004E IRQ 000000F7 INFO 01000005',
              'panic': 'CALL 047A5258 FORMAT 00D3CC0C', 'apfs': 'SEEN 000000EC FOUND 00000088 COUNT 0000001F',
              'log_offsets': [f'{v:08x}' for v in FORMATS]},
            'registry_scope': 'All clients of the instrumented OSSymbol lookup, not all DT interfaces.',
            'seen': [k for i, k in enumerate(KEYS) if 0xec & (1<<i)],
            'found': [k for i, k in enumerate(KEYS) if 0x88 & (1<<i)],
            'apfs_format_offsets_checked': len(FORMATS), 'iokit_media_flags_hex': '1b',
            'apfs_reported_root_hash_extraction_failure': True, 'mountroot_called': True,
            'apfs_reported_missing_default_snapshot': True, 'apfs_reported_missing_payload': True,
            'root_mount_observed': False, 'pid1_observed': False, 'disk_utility_observed': False,
            'installer_ui_observed': False, 'internal_media_write': False}


if __name__ == '__main__':
    record(OUT, observed())
