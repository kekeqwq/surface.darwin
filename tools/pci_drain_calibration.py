"""TCG calibration for the drain-entry EFI (identity gate only; no segment-6 device)."""
import argparse
import hashlib
import json
import os
import re
import selectors
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

import efi
import lease
import lease_trace
import pci_drain_entry
import span_image
from r0 import require, sha
from sources import ROOT

import probe

RESERVE = 10 << 30
START = RESERVE+(80 << 20)
LIMIT = 8 << 20
UART_LIMIT = 64 << 10
BUILT = ROOT/'build/drain-tcg'
MENU = b'BdsDxe: starting Boot0000 "UiApp"'
BODY = b'\r\nDENALI-DRAIN ENTER\r\nDRAIN OBSERVE\r\nDENALI-DRAIN DONE\r\n'


def preflight():
    report = json.loads(pci_drain_entry.EVIDENCE.read_text())
    require(all(sha(ROOT/name) == pin for name, pin in report['inputs'].items()) and
            sha(pci_drain_entry.pci_drain.EVIDENCE) == report['drain_evidence_sha256'], 'drain source/evidence mismatch')
    qemu, fw = lease.firmware()
    require(sha(qemu) in (span_image.QEMU, span_image.QEMU_LINUX), 'unrecognized drain QEMU')
    return report, qemu, fw


def build_tcg(report):
    require(BUILT.resolve() == BUILT and not BUILT.exists(), 'exclusive drain TCG build')
    BUILT.mkdir(mode=0o700)
    tmp = Path(tempfile.mkdtemp(prefix='drain-tcg-build-', dir=ROOT/'build'))
    work = tmp/'tcg0'
    work.mkdir()
    from sources import check
    include = check('edk2')/'MdePkg/Include'
    headers = ['-isystem', str(include), '-isystem', str(include/'AArch64'), '-fshort-wchar']
    env = {**os.environ, 'LC_ALL': 'C'}
    unwrapped = sorted(Path('/nix/store').glob('*-clang-21.1.8/bin/clang'))
    cc = str(unwrapped[0]) if unwrapped else (shutil.which('clang') or pci_drain_entry.CC)
    for src, obj, macros in ((pci_drain_entry.SOURCE, 'entry.obj', ['-DDRAIN_TCG=1']),
                             (pci_drain_entry.pci_drain.SOURCE, 'drain.obj', []),
                             (pci_drain_entry.pci_identity.SOURCE, 'identity.obj', [])):
        subprocess.run([cc, *probe.CROSS, '-Wno-unused-command-line-argument', *headers, *macros, str(src), '-o', str(work/obj)],
                       cwd=work, env=env, stdin=subprocess.DEVNULL, check=True, timeout=25)
    subprocess.run([shutil.which('lld-link') or efi.LLD/'lld-link', *probe.LINK[:-3], '/base:0x48200000', '/map:tcg.map', '/out:tcg.efi',
                    'entry.obj', 'drain.obj', 'identity.obj'], cwd=work, env={**os.environ, 'LC_ALL': 'C'},
                   stdin=subprocess.DEVNULL, check=True, timeout=25)
    image = (work/'tcg.efi').read_bytes()
    require(hashlib.sha256(image).hexdigest() == report['images']['tcg']['sha256'],
            'drain TCG PE differs from accepted build')
    lease.store(BUILT/'tcg.efi', image)
    lease.store(BUILT/'tcg.map', (work/'tcg.map').read_bytes())
    return image


def classify(serial, trace):
    require(0 < len(serial) <= UART_LIMIT and 0 < len(trace) <= LIMIT and trace.endswith(b'\n'), 'drain trace bounds')
    uart = bytearray()
    for line in trace.splitlines():
        if match := lease_trace.DR.fullmatch(line):
            uart.append(int(match[1], 16))
        else:
            require(not re.match(rb'(?:virtio_blk_handle_write|qemu_system_\w+_request)\b', line), 'write or power event')
    require(uart == serial and serial.count(BODY) == 1 and MENU in serial[serial.find(BODY)+len(BODY):],
            'drain report or post-return menu missing')
    return {'verdict': 'OBSERVE', 'efi_return_and_menu': True,
            'scope': 'TCG calibration only; no segment-6 device, so the identity gate reports OBSERVE'}


def capture(work, qemu, fw):
    args = probe.tcg_args(work, True, 768)
    args[args.index('-cpu')+1] = 'cortex-a76,cntfrq=19200000'
    pcs = sorted({int(m.group(2), 16) for m in re.finditer(
        r'\s(denali_pci_(?:drain|observe)|efi_main|report|open_handle|capability|locate|word|snapshot|inspect|matches)\s+([0-9a-fA-F]{16})',
        (BUILT/'tcg.map').read_text())})
    args.extend(['-D', 'device.log', '-d', 'cpu,nochain', '-dfilter', ','.join(f'{pc:#x}+4' for pc in pcs)])
    for event in lease_trace.EVENTS:
        args.extend(['-trace', 'enable='+event])
    serial = bytearray()
    trace = work/'device.log'
    reason = 'timeout'
    deadline = time.monotonic()+30
    with subprocess.Popen(args, cwd=work, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as proc, \
            selectors.DefaultSelector() as sel:
        sel.register(proc.stdout, selectors.EVENT_READ)
        try:
            while time.monotonic() < deadline:
                if shutil.disk_usage(work).free <= RESERVE or (trace.exists() and trace.stat().st_size > LIMIT):
                    reason = 'resource bound'
                    break
                if sel.select(0.25):
                    data = os.read(proc.stdout.fileno(), min(UART_LIMIT+1-len(serial), 8192))
                    serial.extend(data)
                    if not data or len(serial) > UART_LIMIT:
                        reason = 'EOF or console budget'
                        break
                elif BODY in serial and MENU in serial[serial.find(BODY)+len(BODY):]:
                    reason = 'post-return menu candidate'
                    break
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=5)
            if serial:
                lease.store(work/'console.log', bytes(serial))
            else:
                with (work/'console.log').open('xb'):
                    pass
            lease.store(work/'stop.txt', (reason+'\n').encode())
    require(reason == 'post-return menu candidate' and 0 < trace.stat().st_size <= LIMIT, 'drain calibration failed: '+reason)
    return classify(bytes(serial), trace.read_bytes())


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    action = parser.add_mutually_exclusive_group()
    action.add_argument('--capture', action='store_true')
    action.add_argument('--replay', type=Path, metavar='PRIVATE_RUN')
    args = parser.parse_args()
    require(os.geteuid() != 0, 'drain must not run as root')
    os.umask(0o077)
    report, qemu, fw = preflight()
    if args.replay:
        run = args.replay.resolve(strict=True)
        require(run.parent == ROOT/'build' and re.fullmatch(r'drain-calibration-[a-z0-9_]+', run.name), 'invalid private drain path')
        lease.private(run)
        require(lease.checked(run/'stop.txt', 100) == b'post-return menu candidate\n', 'incomplete private drain capture')
        print(json.dumps(classify(lease.checked(run/'console.log', UART_LIMIT),
                                  lease.checked(run/'device.log', LIMIT)), sort_keys=True))
        return
    ready = shutil.disk_usage(ROOT/'build').free > START
    if not args.capture:
        print('PASS: pinned drain TCG PE and firmware; guest not started; space sufficient:', ready)
        return
    require(ready, 'drain requires more than 10 GiB + 80 MiB free; no guest started')
    image = build_tcg(report)
    work = Path(tempfile.mkdtemp(prefix='drain-calibration-', dir=ROOT/'build'))
    print('Drain private run:', work, flush=True)
    boot = work/'synthetic/EFI/BOOT'
    boot.mkdir(parents=True)
    lease.store(boot/'BOOTAA64.EFI', image)
    print(json.dumps(capture(work, qemu, fw), sort_keys=True))


if __name__ == '__main__':
    main()
