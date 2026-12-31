"""Correlate Y93's screen with the exact APFS fileset member and the BSD root checkpoint."""
import json
import mmap
from pathlib import Path
import struct

import collection
import denali_26c91_recovery_photo as decoder
from denali_26c91_bsd import PROFILE
from denali_protection_evidence import record
from r0 import require, sha
from sources import ROOT

OUT = ROOT/'evidence/denali-26c91-y93-live.json'
USB = ROOT/'evidence/denali-26c91-y93-usb.json'
SOURCE = ROOT/'build/y93-kernel-7eluerj8'
LEFT = ROOT/'build/y91-photo-e26f7X1W/source.HEIC'
FULL = ROOT/'build/y91-photo-0unoUt9o/source.HEIC'
DEPLOYMENT = 'b36f2d47d5c8ded069a9c0707e2814ca8476ec5e4a248b190fd7eaefbd072d39'
KERNEL = 'fadc35239cad62fbd4be64bf9f252b7b103ee32d8b935ce5d27513682dface3f'
CALL, FORMAT = 0x047a5258, 0x00d3cc0c


def owner(blob, pc, segment):
    matches = []
    for cmd, p, n in collection.commands(blob, 0, 12):
        if cmd != 0x80000035:
            continue
        _, off, k = struct.unpack_from('<QQI', blob, p+8)
        require(32 <= k < n, 'invalid fileset name')
        member = blob[p+k:p+n].split(bytes(1), 1)[0].decode('ascii')
        for d, t, _ in collection.commands(blob, off, 2 if member == 'com.apple.kernel' else 11):
            if d == 0x19:
                name, _, _, start, size = struct.unpack_from('<16s4Q', blob, t+8)
                if name.rstrip(bytes(1)) == segment and start <= pc < start+size <= len(blob):
                    matches.append(member)
    require(len(matches) == 1, 'missing or ambiguous fileset location')
    return matches[0]


def observed():
    require(sha(USB) == DEPLOYMENT and
            sha(LEFT) == '14f62beac37891d9d430abac5f4b1eb4940db05db1ff6d6aecc89534f14dfcb2' and
            sha(FULL) == 'c9156da0d22aab3fd402371d9482400813e2b51e4b365ec7a1ebddaaa29ffa14',
            'different photos or USB')
    spec = json.loads(USB.read_bytes())
    frame = decoder.photo(FULL, isolate=True)
    require(frame['words'] == ['d3800044', '03000000', 'ffe4c1ad'] and frame['step'] == 228,
            'different D3 packet')
    fileset = SOURCE/(PROFILE+'-fileset')
    image = fileset/'kernel.macho'
    require(sha(fileset/'verified.json') == '5868de6531ad1000530ad364472d7acec2d5209c6ba745ddfdcf54df864423ef'
            and sha(image) == KERNEL == spec['files_sha256']['EFI/UniXNU/Payloads/Y93Kernel.macho']
            and spec['ejected'] and not spec['internal_writes_enabled'] and 'rd=md0' in spec['args'].split(),
            'different kernel or root')
    bsd = (SOURCE/PROFILE/'bsd_init.c').read_text()
    start = bsd.index('d91_note(228, (unsigned)rootdev);')
    require(bsd.index('d91_note(227, 0);') < bsd.index('setconf();') < start <
            bsd.index('vfs_mountroot()', start) < bsd.index('d91_note(229, 0);'), 'wrong mount checkpoint')
    with image.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as blob:
        member = owner(blob, CALL-4, b'__TEXT_EXEC')
        require(member == 'com.apple.filesystems.apfs' == owner(blob, FORMAT, b'__TEXT') and
                blob[FORMAT:FORMAT+100].split(bytes(1))[0] == b'"The global payload bytes pointer is NULL\\n" @%s:%d',
                'panic reporter or format not in expected APFS member')
    return {'scope': 'Y93. setconf returned. APFS reported a null payload during root mount.',
            'version': '27.3.1', 'build': '26C91', 'menu': spec['title'], 'deployment_sha256': DEPLOYMENT,
            'kernel_sha256': KERNEL, 'decoder_sha256': sha(Path(decoder.__file__)), 'IMG_0314': frame,
            'manual_transcription': {'IMG_0313_sha256': sha(LEFT), 'both': 'S228 MOUNT BASESYSTEM PANIC CALL 047A5258',
                'IMG_0314': 'FORMAT 00D3CC0C IO 00000044 IRQ 000000E2 INFO 03000000'},
            'call_and_format_owner': member, 'root_requested': 'md0', 'rootdev_hex': frame['info_hex'],
            'root_selection_observed': True, 'root_mount_observed': False, 'pid1_observed': False,
            'disk_utility_observed': False, 'installer_ui_observed': False, 'internal_media_write': False}


if __name__ == '__main__':
    record(OUT, observed())
