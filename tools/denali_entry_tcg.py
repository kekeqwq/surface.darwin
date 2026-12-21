"""Isolated first-CPU TCG test. Never reuse a span capture or its observer."""
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time

import lease
import probe
from r0 import require
from sources import ROOT
import span_image as span

IMAGE = '1d4eceefd493058606d6e7289c3a749357b26721f32db0010d10b9a7ed878adb'
FIRST = 0x4cb9905c
DRAW = 0x4cb99170
DONE = 0x4cb9919c


def validate(pcs):
    # QEMU logs TB starts: first row setup is part of the preceding block,
    # the first pixel is part of row setup, and the final TB begins at DSB.
    prefix = [span.ENTRY] + [FIRST+i for i in (0, 4, 8, 28, 60, 68, 72, 76, 96, 108, 124,
                                                200, 216, 228, 240, 248, 256, 264)]
    row = [DRAW+4]*111 + [DRAW+28]
    require(pcs == prefix + row + ([DRAW]+row)*63 + [DONE-4], 'unexpected first-CPU execution sequence')


def pixels(data, *, tables=False, mmu=False, c_entry=False, rebase=False, platform=False, prevm=False, bounds=False):
    header = b'P6\n800 600\n255\n'
    require(data.startswith(header) and len(data) == len(header)+800*600*3, 'unexpected PPM')
    left, width, bars = ((128, 432, 14) if platform else (128, 368, 12) if rebase else (128, 304, 10) if c_entry else (128, 240, 8) if mmu else
                         (128, 176, 6) if tables else (96, 112, 4))
    if mmu or c_entry or rebase or platform or prevm:
        start = len(header)+3*(64*800+64)
        require(all(data[start+i*2400:start+i*2400+96] == b'\xff'*96 for i in range(32)), 'pre-switch square missing')
    if prevm:
        start = len(header)+3*(64*800+128)
        count = 7 if bounds else 4
        rgb = b''.join(data[start+i*2400:start+i*2400+192*count] for i in range(32))
        require(rgb == ((b'\xff'*96+bytes(96))*count)*32, 'pre-VM batch squares missing')
        return span.digest(rgb)
    start = len(header)+3*(64*800+left)
    rgb = b''.join(data[start+i*2400:start+i*2400+width*3] for i in range(64))
    require(rgb == ((b'\xff'*48+bytes(48))*(bars-1)+b'\xff'*48)*64, 'first-CPU stripes missing')
    return span.digest(rgb)


def capture_frame(run, verify):
    with socket.socket(socket.AF_UNIX) as conn:
        conn.settimeout(6)
        conn.connect(str(run/'qmp.sock'))
        with conn.makefile('rwb') as stream:
            require('QMP' in json.loads(stream.readline(65536)), 'QMP greeting')
            for cmd in ({'execute': 'qmp_capabilities'}, {'execute': 'screendump', 'arguments': {'filename': 'frame.ppm'}}):
                stream.write(json.dumps(cmd).encode()+b'\n')
                stream.flush()
                for _ in range(16):
                    reply = json.loads(stream.readline(65536))
                    if 'event' not in reply:
                        break
                require('return' in reply, 'QMP failure')
    frame = run/'frame.ppm'
    require(frame.stat().st_size < 2 << 20, 'oversized PPM')
    return verify(frame.read_bytes())


def screenshot(run, *, tables=False, mmu=False, c_entry=False, rebase=False, platform=False, prevm=False, bounds=False):
    return capture_frame(run, lambda data: pixels(data, tables=tables, mmu=mmu, c_entry=c_entry, rebase=rebase,
                                                 platform=platform, prevm=prevm, bounds=bounds))


def capture(run, out, derivative, *, tables=False, mmu=False, c_entry=False, rebase=False, platform=False, prevm=False, bounds=False):
    if bounds:
        import denali_prevm_bounds as variant
    elif prevm:
        import denali_prevm_tcg as variant
    elif platform:
        import denali_platform_tcg as variant
    elif rebase:
        import denali_rebase_tcg as variant
    elif c_entry:
        import denali_c_entry_tcg as variant
    elif mmu:
        import denali_mmu_tcg as variant
    elif tables:
        import denali_tables_tcg as variant
    else:
        variant = sys.modules[__name__]
    qemu, _ = lease.firmware()
    require(lease.digest(qemu) == span.QEMU, 'QEMU drift')
    # Make a fresh, temporary virt tree from the approved fixture; replace only
    # the private kernel copy. This is no longer a span run after substitution.
    span.stage(run, out, 'ramfb')
    payload = run/'synthetic/EFI/UniXNU/Payloads'
    kernel = payload/'kernel.macho'
    kernel.unlink()
    profile = 'denali-prevm-bounds' if bounds else 'denali-prevm' if prevm else 'denali-platform' if platform else 'denali-rebase' if rebase else 'denali-c-entry' if c_entry else 'denali-mmu' if mmu else 'denali-tables' if tables else 'denali-entry'
    shutil.copyfile(derivative/(profile+'-fileset')/'kernel.macho', kernel)
    kernel.chmod(0o400)
    require(lease.digest(kernel) == variant.IMAGE and lease.digest(payload/'kernel.macho.trustcache') == span.CACHE, 'entry inputs')
    cmd = probe.tcg_args(run, True, 1024)
    cmd[cmd.index('-cpu')+1] = 'cortex-a710,cntfrq=19200000'
    cmd[cmd.index('stdio')] = 'file:serial.log'
    regions = variant.REGIONS if mmu or c_entry or rebase or platform or prevm else f'{FIRST:#x}..{variant.DONE+8:#x}'
    entry_pc = variant.ENTRY if c_entry or rebase or platform or prevm else span.ENTRY
    cmd += ['-qmp', 'unix:qmp.sock,server=on,wait=off', '-D', 'trace.log', '-d', 'exec,nochain',
            '-dfilter', f'{entry_pc:#x}+4,{regions}']
    trace = run/'trace.log'
    deadline = time.monotonic()+90
    with (run/'qemu.log').open('xb') as log, subprocess.Popen(cmd, cwd=run, stdin=subprocess.DEVNULL,
                                                              stdout=log, stderr=log) as proc:
        try:
            while proc.poll() is None and time.monotonic() < deadline:
                if trace.exists():
                    require(trace.stat().st_size < 8 << 20 and shutil.disk_usage(run).free > 10 << 30, 'trace or disk budget')
                    pcs = [int(x, 16) for x in re.findall(rb'\[[0-9a-f]+/([0-9a-f]+)/', trace.read_bytes())]
                    if any(pc in pcs for pc in (variant.DONE-4, variant.DONE, variant.DONE+4)):
                        variant.validate(pcs)
                        return screenshot(run, tables=tables, mmu=mmu, c_entry=c_entry, rebase=rebase, platform=platform, prevm=prevm, bounds=bounds)
                time.sleep(.15)
            raise ValueError('no terminal XNU trace')
        finally:
            if proc.poll() is None:
                proc.kill()


if __name__ == '__main__':
    require(len(sys.argv) == 3 and os.geteuid() != 0 and shutil.disk_usage(ROOT).free > 12 << 30, 'workspace, build and space')
    os.umask(0o077)
    tmp = Path(tempfile.mkdtemp(prefix='entry-tcg-', dir=ROOT/'build'))
    print(tmp, flush=True)
    print(capture(tmp, Path(sys.argv[1]).resolve()/'out', Path(sys.argv[2]).resolve()))
