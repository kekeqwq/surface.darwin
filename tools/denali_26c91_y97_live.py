"""Check the APFS diagnostic offsets manually transcribed from IMG_0319 against Y97."""
import json
import mmap

from denali_26c91_recovery_photo import photo
from denali_26c91_mount import KEYS, PROFILE, owner, require, sha, ROOT
from denali_protection_evidence import record

IMAGE = ROOT/'build/y91-photo-cT2M9DzI/source.HEIC'
OUT = ROOT/'evidence/denali-26c91-y97-live.json'
USB = ROOT/'evidence/denali-26c91-y97-usb.json'
KERNEL = ROOT/'build/y96-kernel-8yk1838p'/(PROFILE+'-fileset')/'kernel.macho'
DEPLOYMENT = 'b4658f714847807d1b3675a052dae60638478a99be4d142df8193a60d90db2a5'
FORMATS = {
    0x00d27f94: 'ARV enabled', 0x00d27fd9: 'importing root hash', 0x00d2b949: 'Volume not mounted',
    0x00d3f91b: 'apfs: mountroot called!', 0x00d1e63a: 'device accelerated crypto', 0x00d1e6c3: 'device_handle block size',
    0x00d5dcaf: 'initializing cache', 0x00d5d72c: 'sanity checking',
    0x00d5e456: 'checkpoint search',
    0x00d5e564: 'stable checkpoint indices', 0x00d47823: 'No ER state object',
    0x00d225e2: 'failed to get root-snapshot-name', 0x00d3d623: 'failed to retrieve default root snapshot xid',
    0x00d3cbd5: 'failed to find named root snapshot',
}


def observed():
    require(sha(USB) == DEPLOYMENT and
            sha(IMAGE) == '59b81f89f98078be8490c239f2d28e518c230e2514f1f6dfe8b9b2b12e3255a2',
            'different Y97 evidence')
    frame = photo(IMAGE, isolate=True)
    spec = json.loads(USB.read_bytes())
    require(frame['words'] == ['d380004e', '01000004', 'ffe43dad'] and frame['step'] == 228 and
            spec['ejected'] and not spec['internal_writes_enabled'] and
            spec['files_sha256']['EFI/UniXNU/Payloads/Y97Kernel.macho'] == sha(KERNEL), 'unexpected Y97 run')
    with KERNEL.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as b:
        for offset, match in FORMATS.items():
            require(owner(b, offset, b'__TEXT') == 'com.apple.filesystems.apfs' and b[offset-1] == 0 and
                    match.encode() in b[offset:offset+180].split(bytes(1))[0], 'wrong APFS log entry')
        require(owner(b, 0x047a52fc-4, b'__TEXT_EXEC') == 'com.apple.filesystems.apfs' and
                b'Failed to find the root snapshot' in b[0xd3cc85:0xd3ccba], 'other panic')
    return {'version': '27.3.1', 'build': '26C91', 'menu': spec['title'], 'deployment_sha256': DEPLOYMENT,
            'kernel_sha256': sha(KERNEL), 'IMG_0319': frame,
            'manual_transcription': {'header': 'S228 MOUNT BASESYSTEM IO 0000004E IRQ 000000F4 INFO 01000004',
              'panic': 'CALL 047A52FC FORMAT 00D3CC85', 'apfs': 'SEEN 000000ED FOUND 00000089 COUNT 0000001C',
              'log_offsets': [f'{v:08x}' for v in FORMATS]},
            'registry_scope': 'All clients of the instrumented OSSymbol lookup, not all DT interfaces.',
            'seen': [k for i, k in enumerate(KEYS) if 0xed & (1<<i)],
            'found': [k for i, k in enumerate(KEYS) if 0x89 & (1<<i)],
            'apfs_format_offsets_checked': len(FORMATS), 'iokit_media_flags_hex': '1b',
            'root_hash_import_logged': True, 'root_snapshot_lookup_panic': True, 'mountroot_called': True,
            'apfs_reported_missing_default_snapshot': True, 'missing_payload_log_visible': False,
            'root_mount_observed': False, 'pid1_observed': False, 'disk_utility_observed': False,
            'installer_ui_observed': False, 'internal_media_write': False}


if __name__ == '__main__':
    record(OUT, observed())
