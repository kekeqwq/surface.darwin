"""Terminal VM batch in fixed single-core virt TCG, no physical media."""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import denali_entry_tcg as entry_tcg
import lease
import span_image as span
from r0 import require
from sources import ROOT

import probe

IMAGE = '5ca2383578c722f5b074ba9c8065254a14bf432011cf0649b859717e2598af32'
ARM = 0xfffffff00c296fa0
VM = 0xfffffff00bb8c5e0
TTBR = 0xfffffff00bb9f330
DONE = 0xfffffff00c297b14
HEAD_IMAGE = '12bc053cd10bd351467579439ea4daadab1e807e42713b03275b7c047db6df90'
HEAD_DONE = 0xfffffff00c297b5c
NARROW_IMAGE = '94a49e0199d665a2e02f1e8cfc0f5e087f7dc5e0e25284e66f275d5b8b9abb51'
NARROW_PCS = (span.ENTRY, 0x4cb99290, 0x4cb99648, 0xfffffff00c2971a0, VM, 0xfffffff00bb9f530, 0xfffffff00c297d94)
DISPLAY_IMAGE = '5fa20a213da9a60ba9d5107e3c1c583743ead547f407a6bba2500b3d58c712fa'
MARK = 0xfffffff00bb8b2ec
DISPLAY_PCS = (span.ENTRY, 0x4cb99290, 0x4cb996c0, 0xfffffff00c297220, MARK, 0xfffffff00bb8c768,
               0xfffffff00bb9f5b0, MARK, 0xfffffff00c297e34)
SPLIT_IMAGE = '8df73a2831ce946ddfbf74c512f6a932ecae812d4b622e53e6db7dee56f3465a'
SPLIT_MARK = 0xfffffff00bb8b50c
SPLIT_PCS = (span.ENTRY, 0x4cb99290, 0x4cb996c0, SPLIT_MARK, SPLIT_MARK,
             SPLIT_MARK, SPLIT_MARK, SPLIT_MARK, SPLIT_MARK, SPLIT_MARK,
             0xfffffff00c298520)


def expected(*, head=False, narrow=False, display=False, split=False):
    return SPLIT_PCS if split else DISPLAY_PCS if display else NARROW_PCS if narrow else (span.ENTRY, ARM, VM, TTBR, HEAD_DONE if head else DONE)


def validate(pcs, *, head=False, narrow=False, display=False, split=False):
    require(tuple(pcs) == expected(head=head, narrow=narrow, display=display, split=split), 'missing or repeated VM milestone')


def pixels(data, *, split=False):
    header = b'P6\n800 600\n255\n'
    require(data.startswith(header) and len(data) == len(header)+800*600*3, 'unexpected VM PPM')
    start = len(header)+3*(64*800+128)
    count = 7 if split else 2
    rgb = b''.join(data[start+y*2400:start+y*2400+192*count] for y in range(32))
    require(rgb == ((b'\xff'*96+bytes(96))*count)*32, 'missing pre- or post-VM display marker')
    return span.digest(rgb)


FIELD_IMAGE = '609b3a15a91a89ba565aea341b25f9cb4a62cda27be295dbf33d22301c374787'
FIELD_PCS = (*SPLIT_PCS[:3], *(0xfffffff00bb8b44c,)*7, 0xfffffff00c298550)


REQUEST_IMAGE = '375c1734bb9602aeb589a927734e46e17bf1c576439c4d4b5a5bd2e839be64d0'
REQUEST_PCS = (*SPLIT_PCS[:3], *(0xfffffff00bb8b6cc,)*7, FIELD_PCS[-1])


REASON_IMAGE = 'd166ee64df6f24c6abc535229dcf8b102fdef748d2e831b45db279a8b726a83a'
REASON_PCS = (*SPLIT_PCS[:3], *(0xfffffff00bb8b70c,)*7, 0xfffffff00c298c1c)


def capture(run, out, image, *, head=False, narrow=False, display=False, split=False, field_ec0=False,
            request=False, reason=False, return_probe=False, counts_probe=False):
    require(not counts_probe or return_probe, 'counts require return observer')
    require(not return_probe or reason, 'return requires prior observer')
    require(not reason or request, 'reason requires debugger request')
    require(not request or field_ec0, 'debug request requires EC0')
    require(not field_ec0 or (split and not head and not narrow), 'EC0 requires isolated split profile')
    display = display or split
    points = expected(head=head, narrow=narrow, display=display, split=split)
    digest = SPLIT_IMAGE if split else DISPLAY_IMAGE if display else NARROW_IMAGE if narrow else HEAD_IMAGE if head else IMAGE
    if field_ec0:
        points, digest = (REQUEST_PCS, REQUEST_IMAGE) if request else (FIELD_PCS, FIELD_IMAGE)
    if reason:
        points, digest = REASON_PCS, REASON_IMAGE
    if return_probe:
        import denali_return_pins as ret
        points, digest = ret.PCS, ret.IMAGE
    if counts_probe:
        import denali_counts_pins as counter
        points, digest = counter.PCS, counter.IMAGE
    done = points[-1]
    qemu, _ = lease.firmware()
    require(lease.digest(qemu) == span.QEMU and lease.digest(image) == digest, 'input drift')
    with image.open('rb') as f:
        f.seek(done-span.VA)
        require(f.read(12) == bytes.fromhex('9f3f03d55f2003d5ffffff17'), 'terminal instruction drift')
    span.stage(run, out, 'ramfb')
    p = run/'synthetic/EFI/UniXNU/Payloads/kernel.macho'
    p.unlink()
    shutil.copyfile(image, p)
    p.chmod(0o400)
    require(lease.digest(p) == digest, 'staging drift')
    cmd = probe.tcg_args(run, True, 1024)
    cmd[cmd.index('-cpu')+1] = 'cortex-a710,cntfrq=19200000'
    cmd[cmd.index('stdio')] = 'file:serial.log'
    cmd += ['-D', 'trace.log', '-d', 'exec,nochain', '-dfilter',
            ','.join(f'{pc:#x}+4' for pc in dict.fromkeys(points))]
    if display:
        cmd += ['-qmp', 'unix:qmp.sock,server=on,wait=off']
    deadline = time.monotonic()+75
    trace, serial = run/'trace.log', run/'serial.log'
    with (run/'qemu.log').open('xb') as log, subprocess.Popen(cmd, cwd=run, stdin=subprocess.DEVNULL,
                                                              stdout=log, stderr=log) as proc:
        try:
            while proc.poll() is None and time.monotonic() < deadline:
                require(shutil.disk_usage(run).free > 10 << 30 and
                        all(not p.exists() or p.stat().st_size < 1 << 20 for p in (trace, serial)), 'capture budget')
                if trace.exists():
                    pcs = [int(p, 16) for p in re.findall(rb'\[[0-9a-f]+/([0-9a-f]+)/', trace.read_bytes())]
                    if done in pcs:
                        require(tuple(pcs) == points, 'missing or repeated VM milestone')
                        if head or narrow or display:
                            require(b'window head=0xA878000' in serial.read_bytes(), 'wrong firmware head allocation')
                        output = {'fileset_sha256': digest, 'filtered_pcs': list(map(hex, pcs)),
                                  'head_only_vm': head or narrow or display, 'narrow_bootstrap': narrow or display,
                                  'scope': 'TCG; arm_vm_init returned; TTBR1 and early allocation bounds matched'}
                        if display:
                            output['tile_rgb_sha256'] = entry_tcg.capture_frame(run, lambda data: pixels(data, split=split))
                        return output
                time.sleep(.15)
            raise ValueError('missing VM terminal milestone')
        finally:
            if proc.poll() is None:
                proc.kill()


if __name__ == '__main__':
    require(len(sys.argv) >= 3 and sys.argv[3:] in ([], ['--head'], ['--narrow'], ['--display'], ['--split']) and os.geteuid() != 0 and shutil.disk_usage(ROOT).free > 12 << 30, 'workspace, build and space')
    os.umask(0o077)
    run = Path(tempfile.mkdtemp(prefix='vm-tcg-', dir=ROOT/'build'))
    print(run, flush=True)
    head = sys.argv[3:] == ['--head']
    narrow = sys.argv[3:] == ['--narrow']
    display = sys.argv[3:] == ['--display']
    split = sys.argv[3:] == ['--split']
    profile = 'denali-vm-split-tcg' if split else 'denali-vm-display-tcg' if display else 'denali-vm-narrow-tcg' if narrow else 'denali-vm-head-tcg' if head else 'denali-vm-tcg'
    print(json.dumps(capture(run, Path(sys.argv[1]).resolve()/'out',
                             Path(sys.argv[2]).resolve()/(profile+'-fileset/kernel.macho'), head=head, narrow=narrow, display=display, split=split), indent=2))
