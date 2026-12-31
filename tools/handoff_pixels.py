"""Independent TCG/ramfb check of a visible synthetic post-EBS marker. No XNU or physical media."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import tempfile
import time

import handoff
import lease
from r0 import require
from sources import ROOT, check

PASS = b'DARWINBOOT-FIXTURE: actual GOP boot video after ExitBootServices PASS'
RELEASE = {
    'UniXNU': '33ea3f5bb7a8707b00ad229c766c6bcd839633885d535574185a8bfd5c1db2ac',
    'DarwinBoot': 'd06cc12f902e6a9e92683d8d22ff51634c3cc9d87db3411ac1a770adad650352',
    'DarwinBootValidation': 'c4343b6b0b2e32e6d81099cd4d8c33816e7a3f88eabf137c49333d1eb304514d',
}


def pixels(data):
    header = re.match(rb'P6\n([1-9][0-9]{0,3}) ([1-9][0-9]{0,3})\n255\n', data)
    require(header is not None, 'unexpected PPM header')
    width, height = map(int, header.groups())
    require(64 <= width <= 4096 and 64 <= height <= 4096 and len(data)-header.end() == width*height*3,
            'PPM dimensions or payload length')
    tile = bytearray()
    for y in range(64):
        p = header.end()+y*width*3
        row = data[p:p+64*3]
        expected = b''.join(bytes([0 if ((x ^ y) & 8) else 255])*3 for x in range(64))
        require(row == expected, 'post-EBS pixel mismatch')
        tile.extend(row)
    return {'width': width, 'height': height, 'tile_sha256': hashlib.sha256(tile).hexdigest()}


def capture(run, *, simd=False):
    src = check('DarwinBoot')/'Test'
    fixture = run/'fixture'
    fixture.mkdir()
    for name in ('make-fixtures.py', 'packed_ramdisk.py'):
        shutil.copyfile(src/name, fixture/name)
    asm = (src/'Kernel.S').read_text()
    anchor = '  adr x0, passed\n  b puts\n'
    require(asm.count(anchor) == 1, 'unexpected upstream success anchor')
    marker = (ROOT/'probe/tcg_handoff_pixels.inc').read_text()
    if simd:
        asm = (ROOT/'probe/simd_check.inc').read_text() + '\n' + asm
        marker = '''  // Synthetic EL1 only. Restore CPACR before any visible success.
  mrs x4, cpacr_el1
  orr x5, x4, #(3 << 20)
  msr cpacr_el1, x5
  isb
  simd_check .Lsimd_failed
  msr cpacr_el1, x4
  isb
  b .Lsimd_ok
.Lsimd_failed:
  msr cpacr_el1, x4
  isb
  b failed
.Lsimd_ok:
''' + marker
    (fixture/'Kernel.S').write_text(asm.replace(anchor, marker+anchor))
    payload = handoff.stage(run, fixture, True)
    for module, digest in RELEASE.items():
        path = payload.parent.parent/'BOOT/BOOTAA64.EFI' if module == 'UniXNU' else payload/(module+'.efi')
        require(handoff.sha(path) == digest, 'unexpected staged firmware module: '+module)
    shutil.copyfile(src/'window-size.c', fixture/'window-size.c')
    handoff.oversized(payload, fixture)
    lease.firmware()  # check the already pinned QEMU and firmware set
    args = handoff.tcg_args(run, True, 768)
    args[args.index('stdio')] = 'file:serial.log'
    # Path is relative to the private QEMU cwd. QMP only reads a screenshot.
    args += ['-qmp', 'unix:qmp.sock,server=on,wait=off']
    serial = run/'serial.log'
    frame = run/'frame.ppm'
    deadline = time.monotonic()+60
    with (run/'qemu.log').open('xb') as err, subprocess.Popen(args, cwd=run, stdin=subprocess.DEVNULL,
                                                            stdout=err, stderr=err) as proc:
        try:
            while time.monotonic() < deadline and proc.poll() is None:
                if serial.exists():
                    require(serial.stat().st_size <= 1 << 20, 'serial budget exceeded')
                    text = serial.read_bytes()
                    if PASS in text:
                        break
                    require(not any(x in text for x in (b'DARWINBOOT-FIXTURE: FAIL', b'Synchronous Exception', b'ASSERT')), 'guest failure')
                time.sleep(.1)
            else:
                raise ValueError('no post-EBS marker')
            clean = re.sub(rb'\x1b\[[0-9;?]*[ -/]*[@-~]', b'', text).decode('ascii', 'replace').replace('\r', '')
            handoff.verify(clean, True)
            with socket.socket(socket.AF_UNIX) as conn:
                conn.settimeout(5)
                conn.connect(str(run/'qmp.sock'))
                with conn.makefile('rwb') as stream:
                    require('QMP' in json.loads(stream.readline(65536)), 'QMP greeting')
                    for command in ({'execute': 'qmp_capabilities'}, {'execute': 'screendump', 'arguments': {'filename': frame.name}}):
                        stream.write(json.dumps(command).encode()+b'\n')
                        stream.flush()
                        for _ in range(16):
                            reply = json.loads(stream.readline(65536))
                            if 'event' not in reply:
                                break
                        require('return' in reply, f'QMP request failed: {reply}')
            require(frame.stat().st_size <= 4096*4096*3+64, 'frame budget exceeded')
            return pixels(frame.read_bytes())
        finally:
            if proc.poll() is None:
                proc.kill()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--simd', action='store_true', help='require AdvSIMD correct result before drawing')
    options = parser.parse_args()
    require(os.geteuid() != 0 and shutil.disk_usage(ROOT).free > 11 << 30, 'non-root and >11 GiB required')
    os.umask(0o077)
    run = Path(tempfile.mkdtemp(prefix='handoff-pixels-', dir=ROOT/'build'))
    print('Private run:', run, flush=True)
    report = capture(run, simd=options.simd)
    report['simd_known_answer_required'] = options.simd
    print(json.dumps(report, sort_keys=True))


if __name__ == '__main__':
    main()
