"""Disposable QEMU virt calibration for the TCG-only return-without-EBS shadow driver."""
import argparse
import json
import os
import re
import selectors
import shutil
import struct
import subprocess
import tempfile
import time
from pathlib import Path

import adt
import denali_shadow_stage as stage
import efi
import lease
import lease_trace
import pci_calibration as p2
import span_image
from r0 import require, sha
from sources import ROOT

TCG = ROOT/'build/tcg-shadow-genfw.qT4VLOmV/TcgShadow.efi'
TCG_SHA = 'beb31ed319fee733c4dc958e19f0b060f6b01b103b60f4588f8ceab85c0ee876'
EXITSERVICE = 0x476915e0  # only this pinned TCG firmware
MARKER = b'TCG-SHADOW projection accepted; no EBS'
RETURN = b'UNIXNU: menu: entry 0 returned Aborted'
MENU = b'UNIXNU: menu: shown 1 entries'
CONFIG = b'''version = 1
[boot]
timeout = 1
fallback_timeout = 30
default = "shadow-tcg"
[kits]
autoload = false
[[driver]]
path = "Payloads/TcgShadow.efi"
[[entry]]
id = "shadow-tcg"
title = "TCG return-only memory projection"
type = "xnu"
path = "Payloads/inert-shadow.macho"
args = "window-auto=0"
'''


def fixtures():
    driver = stage.pinned(TCG, 33792, TCG_SHA)
    require(TCG_SHA != stage.SHADOW_SHA and MARKER.decode().encode('utf-16-le') in driver and
            'DENALI-SHADOW projection accepted'.encode('utf-16-le') not in driver, 'non-TCG driver')
    efi.inspect(driver, 'TCG-only return driver', 11)
    tree = {'': {'name': b'device-tree\0'}, '/chosen': {'name': b'chosen\0',
            'darwinboot-memory-size': struct.pack('<Q', 256 << 20), 'darwinboot-memory-excluded': bytes(1024)},
            '/chosen/memory-map': {'name': b'memory-map\0'}}
    blob = stage.encode(tree)
    require(adt.decode(blob) == tree, 'TCG ADT encoding')
    return {'EFI/BOOT/BOOTAA64.EFI': stage.pinned(stage.UNIXNU, 99328, stage.UNIXNU_SHA),
            'EFI/UniXNU/Payloads/TcgShadow.efi': driver, 'EFI/UniXNU/unixnu.toml': CONFIG,
            'EFI/UniXNU/Payloads/inert-shadow.macho': stage.inert_macho(),
            'EFI/UniXNU/Payloads/inert-shadow.macho.adt': blob}


def check(serial, trace):
    require(0 < len(trace) <= p2.LIMIT and 0 < len(serial) <= p2.UART_LIMIT and trace.endswith(b'\n'), 'shadow capture bounds')
    uart = bytearray()
    flash, reads = 0, 0
    for line in trace.splitlines():
        if hit := lease_trace.DR.fullmatch(line):
            uart.append(int(hit[1], 16))
        elif line.startswith(b'pflash_io_write '):
            flash += 1
        elif line.startswith(b'virtio_blk_handle_read '):
            reads += 1
        require(not re.match(rb'^ PC=|virtio_blk_handle_write|qemu_system_(shutdown|powerdown)_request', line),
                'shadow trace reached EBS filter or a forbidden device event')
    require(uart == serial and flash and reads and b'ASSERT' not in serial and b'Synchronous Exception' not in serial,
            'shadow console, trace sanity or firmware exception')
    require(serial.count(MARKER) == serial.count(RETURN) == 1 and serial.count(MENU) >= 2 and
            serial.find(MENU) < serial.index(MARKER) < serial.index(RETURN) < serial.rindex(MENU),
            'did not see successful projection, explicit refusal and new UniXNU menu')
    return {'scope': 'QEMU virt calibration; no Denali, root, kernel or hardware qualification', 'private_flash_io_events': flash,
            'fat_reads': reads, 'fat_writes': 0, 'exit_boot_services_trace_events': 0,
            'returned_after_projection': True, 'second_menu_seen': True}


def capture(work, args):
    log = bytearray()
    reason = 'timeout'
    start = time.monotonic()
    trace = work/'device.log'
    with subprocess.Popen(args, cwd=work, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as proc, \
            selectors.DefaultSelector() as reader:
        reader.register(proc.stdout, selectors.EVENT_READ)
        try:
            while time.monotonic()-start < 24:
                if shutil.disk_usage(work).free <= p2.RESERVE or (trace.exists() and trace.stat().st_size > p2.LIMIT):
                    reason = 'resource bound'
                    break
                if reader.select(0.2):
                    next_ = os.read(proc.stdout.fileno(), min(8192, p2.UART_LIMIT+1-len(log)))
                    log.extend(next_)
                    if not next_ or len(log) > p2.UART_LIMIT:
                        reason = 'EOF or UART bound'
                        break
                elif log.count(MENU) >= 2 and b'UNIXNU: menu: entry 0 returned' in log:
                    reason = 'new menu after dispatch'
                    break
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=5)
            if log:
                lease.store(work/'console.log', bytes(log))
            lease.store(work/'stop.txt', (reason+'\n').encode())
    require(reason == 'new menu after dispatch' and 0 < trace.stat().st_size <= p2.LIMIT, 'shadow capture failed: '+reason)
    return check(bytes(log), trace.read_bytes())


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--capture', action='store_true')
    args = parser.parse_args()
    require(os.geteuid() != 0, 'not root')
    os.umask(0o077)
    data = fixtures()
    qemu, fw = lease.firmware()
    require(sha(qemu) in (span_image.QEMU, span_image.QEMU_LINUX), 'shadow QEMU identity')
    available = shutil.disk_usage(ROOT/'build').free > p2.START
    if not args.capture:
        print(json.dumps({'fixtures': {name: stage.digest(blob) for name, blob in data.items()},
                          'space_sufficient': available, 'qemu_started': False}, sort_keys=True))
        return
    require(available, 'shadow requires more than 10 GiB + 80 MiB free; QEMU not started')
    work = Path(tempfile.mkdtemp(prefix='tcg-shadow-run-', dir=ROOT/'build'))
    print('TCG shadow calibration:', work, flush=True)
    for name, blob in data.items():
        path = work/'synthetic'/name
        path.parent.mkdir(parents=True, exist_ok=True)
        lease.store(path, blob)
    cmd = p2.sandbox_args(work, qemu, fw)
    cmd.extend(['-D', 'device.log', '-d', 'cpu,nochain', '-dfilter', f'{EXITSERVICE:#x}+4'])
    for event in lease_trace.EVENTS:
        cmd.extend(['-trace', 'enable='+event])
    print(json.dumps(capture(work, cmd), sort_keys=True))


if __name__ == '__main__':
    main()
