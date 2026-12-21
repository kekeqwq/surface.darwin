"""TCG only: boot RELEASE UniXNU and DarwinBoot into a synthetic Mach-O, never XNU."""
import os
import re
import selectors
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import efi
from r0 import require, sha
from sources import ROOT, check

from probe import tcg_args

MODULES = ROOT / 'build/efi-reference'
CONFIG = '''version = 1
[boot]
timeout = 1
default = "synthetic"
[kits]
autoload = false
[[driver]]
path = "Payloads/DarwinBoot.efi"
[[driver]]
path = "Payloads/DarwinBootValidation.efi"
[[entry]]
id = "synthetic"
title = "TCG synthetic handoff"
type = "xnu"
path = "Payloads/kernel.macho"
args = "darwinboot.fixture=1"
initrd = "Payloads/ramdisk.bin"
'''


def console(tmp, graphics, ram_mib):
    # The fixture loops in WFE after its PL011 message. Stop on that line, never on the pre-EBS message.
    cmd = tcg_args(tmp, graphics, ram_mib)
    data = bytearray()
    until = time.monotonic() + 50
    with subprocess.Popen(cmd, cwd=tmp, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT) as proc, selectors.DefaultSelector() as sel:
        try:
            sel.register(proc.stdout, selectors.EVENT_READ)
            while len(data) < 1024**2 and sel.select(max(0, until - time.monotonic())):
                chunk = os.read(proc.stdout.fileno(), 8192)
                if not chunk:
                    break
                data.extend(chunk)
                if re.search(rb'DARWINBOOT-FIXTURE: [^\n]*\n|ASSERT|Synchronous Exception', data):
                    break
        finally:
            proc.kill()
    return re.sub(rb'\x1b\[[0-9;?]*[ -/]*[@-~]', b'', data).decode('ascii', 'replace').replace('\r', '')


def stage(tmp, tests, graphics):
    boot = tmp / 'synthetic/EFI/BOOT'
    boot.mkdir(parents=True)
    payload = boot.parent / 'UniXNU/Payloads'
    payload.mkdir(parents=True)
    shutil.copyfile(MODULES / 'UniXNU.efi', boot / 'BOOTAA64.EFI')
    for name in ('DarwinBoot.efi', 'DarwinBootValidation.efi'):
        shutil.copyfile(MODULES / name, payload / name)
    (payload.parent / 'unixnu.toml').write_text(CONFIG)
    tools = os.pathsep.join(map(str, (efi.CLANG, efi.LLD, efi.LLVM, os.environ['PATH'])))
    subprocess.run([sys.executable, '-B', tests / 'make-fixtures.py', payload,
                    *(['--memory-size', '0x20000000', '--gop'] if graphics else [])],
                   env=dict(os.environ, PATH=tools), check=True, timeout=30)
    if graphics:
        sys.path.insert(0, str(tests))
        from packed_ramdisk import pack
        raw = payload / 'ramdisk.bin'
        raw.write_bytes(raw.read_bytes().ljust(8192, b'\0'))
        packed = payload / 'ramdisk.packed'
        pack(raw, packed)
        packed.replace(raw)
    print('case', 'ramfb, 512 MiB window, packed' if graphics else 'headless, 256 MiB window, raw',
          'synthetic Mach-O', sha(payload / 'kernel.macho'), flush=True)
    return payload


def oversized(payload, tests):
    # The pinned generator tests >8 GiB, but WindowSize.h now admits up to 16 GiB.
    # Change only the malformed fixture, to the first too-large value from Test/window-size.c.
    path = payload / 'large-memory-window.macho.adt'
    data = path.read_bytes()
    require(data.endswith(struct.pack('<Q', 0x200200000)) and
            '0x400200000ULL' in (tests / 'window-size.c').read_text(), 'unexpected window test')
    path.write_bytes(data[:-8] + struct.pack('<Q', 0x400200000))
    print('negative ADT window: 0x400200000', sha(path))


def verify(text, graphics):
    markers = [r'UNIXNU: config: loaded \EFI\UniXNU\unixnu.toml', 'DARWINBOOT: loader v2 installed EL1',
               'DARWINBOOT-VALIDATION: 33 rejected requests; firmware retained PASS',
               'DARWINBOOT-VIDEO-VALIDATION: 8 malformed/unsupported GOP field sets refused PASS',
               'UNIXNU: menu: timeout, booting default 0',
               'UNIXNU: xnu: handing off 0 staged kext(s) to loader',
               'owned=0x20000000' if graphics else 'owned=0x10000000',
               'DARWINBOOT: command line: darwinboot.fixture=1',
               'DARWINBOOT: inputs validated; exiting boot services',
               ('DARWINBOOT-FIXTURE: actual GOP boot video after ExitBootServices PASS' if graphics else
                'DARWINBOOT-FIXTURE: boot_args, RAMDisk, TrustCache, zero-fill and MMU-off entry PASS')]
    require(not re.search(r'DARWINBOOT[^\n]*FAIL|ASSERT|Synchronous Exception|UNIXNU: driver [^\n]*failed', text),
            'loader failure')
    pos = 0
    for marker in markers:
        require(text.count(marker) == 1 and marker in text[pos:], 'missing, repeated or out-of-order: ' + marker)
        pos = text.index(marker, pos) + len(marker)
        print(marker)


def main():
    tests = check('DarwinBoot') / 'Test'
    for name in ('UniXNU', 'DarwinBoot', 'DarwinBootValidation'):
        efi.inspect((MODULES / (name + '.efi')).read_bytes(), name, 10 if name == 'UniXNU' else 11)
    for case in ('control', 'headless', 'ramfb'):
        graphics = case == 'ramfb'
        with tempfile.TemporaryDirectory() as work:
            tmp = Path(work).resolve()
            payload = stage(tmp, tests, graphics)
            if case != 'control':
                oversized(payload, tests)
            text = console(tmp, graphics, 768 if graphics else 512)
            (ROOT / f'build/handoff-{case}.log').write_text(text)
            if case == 'control':
                require('Out of Resources; firmware retained\nDARWINBOOT-VALIDATION: FAIL' in text and
                        'DARWINBOOT-FIXTURE: boot_args' in text and 'ASSERT' not in text, 'control changed')
                print('control: 0x200200000 -> Out of Resources; validation FAIL; default still booted')
            else:
                verify(text, graphics)
    check('DarwinBoot')
    print('PASS: two synthetic TCG handoffs; no Surface firmware or XNU tested')


if __name__ == '__main__':
    main()
