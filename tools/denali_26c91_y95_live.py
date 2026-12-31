"""Check the APFS diagnostic offsets manually transcribed from IMG_0317 against Y95."""
import json
import mmap

from denali_26c91_recovery_photo import photo
from denali_26c91_mount import KEYS, PROFILE, owner, require, sha, ROOT
from denali_protection_evidence import record

IMAGE = ROOT/'build/y91-photo-M4x1m2gu/source.HEIC'
OUT = ROOT/'evidence/denali-26c91-y95-live.json'
USB = ROOT/'evidence/denali-26c91-y95-usb.json'
KERNEL = ROOT/'build/y95-kernel-98pub0mv'/(PROFILE+'-fileset')/'kernel.macho'
DEPLOYMENT = 'adb51522668c6fa752cb6871a5394a8a943c4a98d8df602ee9bea5983c226759'
FORMATS = {
    0x00d2788a: 'boot from ramdisk', 0x00d2d3dc: 'Starting ThreadPool',
    0x00d2d465: 'threads would be used', 0x00d685d1: 'specread work queue',
    0x00d1e63a: 'device accelerated crypto', 0x00d1e6c3: 'device_handle block size',
    0x00d5dcaf: 'initializing cache', 0x00d5e456: 'checkpoint search',
    0x00d5e564: 'stable checkpoint indices', 0x00d47823: 'No ER state object',
    0x00d225e2: 'failed to get root-snapshot-name', 0x00d3d623: 'failed to retrieve default root snapshot xid',
    0x00d3d6fc: 'global payload bytes pointer is NULL', 0x00d3cbd5: 'failed to find named root snapshot',
}


def observed():
    require(sha(USB) == DEPLOYMENT and
            sha(IMAGE) == 'e62019e20c9b642f7e6a99a575ec0d45e57c23d935a75dc7c2c624508bbead96',
            'different Y95 evidence')
    frame = photo(IMAGE, isolate=True)
    spec = json.loads(USB.read_bytes())
    require(frame['words'] == ['d380004e', '03000000', 'ffe4556c'] and frame['step'] == 228 and
            spec['ejected'] and not spec['internal_writes_enabled'] and
            spec['files_sha256']['EFI/UniXNU/Payloads/Y95Kernel.macho'] == sha(KERNEL), 'unexpected Y95 run')
    with KERNEL.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as b:
        for offset, match in FORMATS.items():
            require(owner(b, offset, b'__TEXT') == 'com.apple.filesystems.apfs' and b[offset-1] == 0 and
                    match.encode() in b[offset:offset+180].split(bytes(1))[0], 'wrong APFS log entry')
        require(owner(b, 0x047a5258-4, b'__TEXT_EXEC') == 'com.apple.filesystems.apfs' and
                b'global payload bytes pointer is NULL' in b[0xd3cc0c:0xd3cc40], 'other panic')
    return {'version': '27.3.1', 'build': '26C91', 'menu': spec['title'], 'deployment_sha256': DEPLOYMENT,
            'kernel_sha256': sha(KERNEL), 'IMG_0317': frame,
            'manual_transcription': {'header': 'S228 MOUNT BASESYSTEM IO 0000004E IRQ 000000E4 INFO 03000000',
              'panic': 'CALL 047A5258 FORMAT 00D3CC0C', 'apfs': 'SEEN 000000FC FOUND 00000088 COUNT 00000011',
              'log_offsets': [f'{v:08x}' for v in FORMATS]},
            'registry_scope': 'All clients of the instrumented OSSymbol lookup, not all DT interfaces.',
            'seen': [k for i, k in enumerate(KEYS) if 0xfc & (1<<i)],
            'found': [k for i, k in enumerate(KEYS) if 0x88 & (1<<i)],
            'apfs_format_offsets_checked': len(FORMATS), 'apfs_reported_ramdisk': True,
            'apfs_reported_missing_default_snapshot': True, 'apfs_reported_missing_payload': True,
            'root_mount_observed': False, 'pid1_observed': False, 'disk_utility_observed': False,
            'installer_ui_observed': False, 'internal_media_write': False}


if __name__ == '__main__':
    record(OUT, observed())
