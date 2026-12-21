"""Terminal VM batch in fixed single-core virt TCG, no physical media."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time

import denali_entry_tcg as entry_tcg
import lease
import probe
from r0 import require
from sources import ROOT
import span_image as span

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
SPLIT_IMAGE = '2dbd170ffb9cb31c5aaf3da5098735a26067f71da07cae519558cf113894f03e'
SPLIT_MARK = 0xfffffff00bb8b2cc
SPLIT_PCS = (span.ENTRY, 0x4cb99290, 0x4cb996c0, 0xfffffff00c297220, SPLIT_MARK, 0xfffffff00bb8c760,
             SPLIT_MARK, SPLIT_MARK, SPLIT_MARK, 0xfffffff00bb9f5b0, SPLIT_MARK, SPLIT_MARK, SPLIT_MARK,
             0xfffffff00c297e60)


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


def capture(run, out, image, *, head=False, narrow=False, display=False, split=False):
    display = display or split
    points = expected(head=head, narrow=narrow, display=display, split=split)
    done = points[-1]
    digest = SPLIT_IMAGE if split else DISPLAY_IMAGE if display else NARROW_IMAGE if narrow else HEAD_IMAGE if head else IMAGE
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
                        validate(pcs, head=head, narrow=narrow, display=display, split=split)
                        if head or narrow or display:
                            require(b'window head=0xA878000' in serial.read_bytes(), 'wrong firmware head allocation')
                        output = dict(fileset_sha256=digest, filtered_pcs=list(map(hex, pcs)),
                                      head_only_vm=head or narrow or display, narrow_bootstrap=narrow or display,
                                      scope='TCG; arm_vm_init returned; TTBR1 and early allocation bounds matched')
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
