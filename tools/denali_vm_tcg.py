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


def expected(*, head=False, narrow=False):
    return NARROW_PCS if narrow else (span.ENTRY, ARM, VM, TTBR, HEAD_DONE if head else DONE)


def validate(pcs, *, head=False, narrow=False):
    require(tuple(pcs) == expected(head=head, narrow=narrow), 'missing or repeated VM milestone')


def capture(run, out, image, *, head=False, narrow=False):
    points = expected(head=head, narrow=narrow)
    done = points[-1]
    digest = NARROW_IMAGE if narrow else HEAD_IMAGE if head else IMAGE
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
            ','.join(f'{pc:#x}+4' for pc in points)]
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
                        validate(pcs, head=head, narrow=narrow)
                        if head or narrow:
                            require(b'window head=0xA878000' in serial.read_bytes(), 'wrong firmware head allocation')
                        return dict(fileset_sha256=digest, filtered_pcs=list(map(hex, pcs)), head_only_vm=head or narrow, narrow_bootstrap=narrow,
                                    scope='TCG; arm_vm_init returned; TTBR1 and early allocation bounds matched')
                time.sleep(.15)
            raise ValueError('missing VM terminal milestone')
        finally:
            if proc.poll() is None:
                proc.kill()


if __name__ == '__main__':
    require(len(sys.argv) >= 3 and sys.argv[3:] in ([], ['--head'], ['--narrow']) and os.geteuid() != 0 and shutil.disk_usage(ROOT).free > 12 << 30, 'workspace, build and space')
    os.umask(0o077)
    run = Path(tempfile.mkdtemp(prefix='vm-tcg-', dir=ROOT/'build'))
    print(run, flush=True)
    head = sys.argv[3:] == ['--head']
    narrow = sys.argv[3:] == ['--narrow']
    profile = 'denali-vm-narrow-tcg' if narrow else 'denali-vm-head-tcg' if head else 'denali-vm-tcg'
    print(json.dumps(capture(run, Path(sys.argv[1]).resolve()/'out',
                             Path(sys.argv[2]).resolve()/(profile+'-fileset/kernel.macho'), head=head, narrow=narrow), indent=2))
