"""Locate the Y92 panic reporting call. A return address here is not a faulting PC."""
import json
from pathlib import Path
import re

import denali_26c91_recovery_photo as decoder
from denali_26c91_bsd import PHASE, PROFILE, recovery
from denali_protection_evidence import record
from r0 import require, sha
from sources import ROOT

USB = ROOT/'evidence/denali-26c91-y92-usb.json'
OUT = ROOT/'evidence/denali-26c91-y92-live.json'
SOURCE = ROOT/'build/y92-kernel-w05qolj4'
LEFT = ROOT/'build/y91-photo-xlqzvtb1/source.HEIC'
FULL = ROOT/'build/y91-photo-K45HjuNb/source.HEIC'
MAP = '4ca229f81fc77d2730f88eeb9439dc3469165bea68069e72f63e3ac796361069'
DEPLOYMENT = '405a8f16087673631a446b86721764edfe081cb0d3064f9cc3570df6ad3cc310'


def symbol(link_map, delta, pc):
    site = recovery.VA+pc-delta
    target = []
    for line in link_map.read_bytes().splitlines():
        m = re.match(rb'^0x([0-9A-Fa-f]+)\s+0x([0-9A-Fa-f]+)\s+\[\s*\d+\]\s+(\w+)$', line)
        if m:
            start, length = (int(v, 16) for v in m.groups()[:2])
            if start <= site < start+length:
                target.append((m[3].decode('ascii'), site-start))
    require(len(target) == 1, 'missing or ambiguous native code location')
    return target[0]


def observed():
    require(sha(USB) == DEPLOYMENT and
            sha(LEFT) == 'e955c1a3657eb9bcac02b7a15cac4113c6fb214bab8ea61b456cda87484da53e' and
            sha(FULL) == '8fc1e55ee2fcab2cb6d31323cfa2783f298f8b5b399bb90a8d9b3706beeefb45',
            'different photos or USB')
    spec = json.loads(USB.read_bytes())
    frame = decoder.photo(FULL)
    require(frame['words'] == ['d3800044', '0000001a', 'ffe2aedd'] and
            PHASE[int(frame['info_hex'], 16)] == 'INIT SDT', 'different D3 packet')
    fileset = SOURCE/(PROFILE+'-fileset')
    link_map = SOURCE/PROFILE/'mach.development.map'
    require(sha(link_map) == MAP and
            sha(fileset/'verified.json') == 'c478d112c49063f961aabc1fb8601c44c759d33064943f58e6929d2ae8dd1861',
            'wrong build')
    meta = json.loads((fileset/'verified.json').read_bytes())
    image = fileset/'kernel.macho'
    require(meta['sha256'] == sha(image) == spec['files_sha256']['EFI/UniXNU/Payloads/Y92Kernel.macho']
            and spec['ejected'] and not spec['internal_writes_enabled'], 'USB kernel pin')
    caller, offset = symbol(link_map, meta['text_delta'], 0x052a9604-4)
    with image.open('rb') as f:
        f.seek(0x0022fd18)
        require(f.read(128).startswith(b'%s at pc 0x%016llx, lr 0x%016llx (saved state:') and
                caller == '_panic_with_thread_kernel_state', 'wrong panic call or format')
    return {'scope': 'Y92. Last reported BSD pseudo-device is SDT. The exception PC was not captured.',
            'version': '27.3.1', 'build': '26C91', 'menu': spec['title'], 'deployment_sha256': DEPLOYMENT,
            'kernel_sha256': meta['sha256'], 'link_map_sha256': MAP, 'decoder_sha256': sha(Path(decoder.__file__)),
            'IMG_0312': frame, 'manual_transcription': {'IMG_0311_sha256': sha(LEFT),
                'both': 'S226 INIT SDT PANIC CALL 052A9604', 'IMG_0312': 'FORMAT 0022FD18 IO 00000044 IRQ 00000078 INFO 0000001A'},
            'last_checkpoint': 'sdt_init', 'panic_reporter': caller, 'report_call_offset_bytes': offset,
            'fault_pc_verified': False, 'root_selection_observed': False, 'root_mount_observed': False,
            'disk_utility_observed': False, 'installer_ui_observed': False, 'internal_media_write': False}


if __name__ == '__main__':
    record(OUT, observed())
