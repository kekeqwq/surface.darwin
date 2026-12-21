"""P2 isolated TCG calibration tooling (not a formal run or a Surface result)."""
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

import lease
import lease_trace
import pci_entry
import span_image
from r0 import require, sha
from sources import ROOT

import probe

RESERVE = 10 << 30
START = RESERVE+(80 << 20)
LIMIT = 8 << 20
UART_LIMIT = 64 << 10
BUILT = ROOT/'build/p2-link.Nx9TfAPG'
RETURN, CONOUT = 0x4768d964, 0x6fcb5048
IMAGE_PCS = (0x48201000, 0x48201094, 0x482010fc, 0x4820111c, 0x4820113c, 0x48201154, 0x482011a8,
             0x482011b4, 0x482012dc, 0x4820149c, 0x482014f0, 0x48201610, 0x48201640, 0x48201678,
             0x482016d8, 0x4820188c)
MENU = b'BdsDxe: starting Boot0000 "UiApp"'
BODY = b'\r\nDENALI-P2 ENTER\r\nP2 MISSING\r\nDENALI-P2 DONE\r\n'
FRAME_LIMIT = 512


def preflight():
    report = json.loads(pci_entry.EVIDENCE.read_text())
    require(all(sha(ROOT/name) == pin for name, pin in report['inputs'].items()) and
            sha(pci_entry.pci_identity.EVIDENCE) == report['identity_evidence_sha256'], 'P2 source/evidence mismatch')
    qemu, fw = lease.firmware()
    require(sha(qemu) in (span_image.QEMU, span_image.QEMU_LINUX), 'unrecognized P2 QEMU')
    require(BUILT.resolve() == BUILT and pci_entry.inspect(BUILT, 'tcg') == report['images']['tcg'], 'P2 TCG PE drift')
    image = (BUILT/'tcg.efi').read_bytes()
    require(len(image) == 5120 and hashlib.sha256(image).hexdigest() == report['images']['tcg']['sha256'] !=
            report['images']['denali']['sha256'], 'P2 non-TCG image')
    return image, qemu, fw


def sandbox_args(tmp, qemu, fw):
    args = probe.tcg_args(tmp, True, 768)
    expected = [qemu, '-machine', 'virt,accel=tcg,gic-version=3', '-cpu', 'cortex-a76', '-smp', '1', '-m', '768',
                '-nodefaults', '-no-reboot', '-display', 'none', '-monitor', 'none', '-serial', 'stdio', '-nic', 'none',
                '-drive', f'if=pflash,unit=0,format=raw,readonly=on,file={fw / "edk2-aarch64-code.fd"}',
                '-drive', 'if=pflash,unit=1,format=raw,file=vars.fd',
                '-drive', 'if=none,id=esp,format=raw,readonly=on,file=fat:synthetic',
                '-device', 'virtio-blk-pci,drive=esp', '-device', 'ramfb']
    require(args == expected, 'P2 TCG sandbox argv drift')
    args[args.index('-cpu')+1] = 'cortex-a76,cntfrq=19200000'
    return args


def command(tmp, qemu, fw):
    args = sandbox_args(tmp, qemu, fw)
    args.extend(['-D', 'device.log', '-d', 'cpu,nochain', '-dfilter',
                 ','.join(f'{pc:#x}+4' for pc in (*IMAGE_PCS, RETURN, CONOUT))])
    for event in lease_trace.EVENTS:
        args.extend(['-trace', 'enable='+event])
    return args


def classify(serial, trace, *, detailed=False):
    """Minimum calibration evidence. Unknown firmware/RVA behavior fails for later analysis."""
    require(0 < len(serial) <= UART_LIMIT and 0 < len(trace) <= LIMIT and trace.endswith(b'\n'), 'P2 trace bounds')
    uart = bytearray()
    entries, returns, history = [], [], []
    active = False
    at = 0
    while at < len(trace):
        if trace.startswith(b' PC=', at):
            state = lease_trace.CPU.match(trace, at)
            require(state is not None, 'malformed P2 CPU frame')
            pc, *registers, sp, flags = (int(v, 16) for v in state.groups())
            at = state.end()
            require(pc in (*IMAGE_PCS, RETURN, CONOUT), 'unselected P2 CPU trace address')
            if pc == IMAGE_PCS[0]:
                require(not entries and registers[30] == RETURN and all(registers[:2]) and
                        flags & 15 == 5 and sp and not sp % 16, 'wrong P2 EFI entry or caller')
                entries.append((sp, len(uart)))
                active = True
            if active:
                history.append((pc, registers, sp, flags, len(uart)))
                require(len(history) <= FRAME_LIMIT and flags & 15 == 5 and sp and not sp % 16, 'P2 CPU frame budget or state')
                if pc == RETURN:
                    require(not registers[0] and sp == entries[-1][0], 'wrong P2 firmware return status or stack')
                    returns.append(len(uart))
                    active = False
            continue
        stop = trace.find(b'\n', at)
        require(stop >= at, 'truncated P2 trace event')
        line = trace[at:stop]
        at = stop+1
        if match := lease_trace.DR.fullmatch(line):
            uart.append(int(match[1], 16))
            continue
        require(not re.match(rb'(?:virtio_blk_handle_write|qemu_system_\w+_request)\b', line) and
                (not active or line.startswith(b'pl011_write ')), 'unexpected write, power or device activity during P2')
    pcs = [item[0] for item in history]
    require(len(entries) == len(returns) == 1 and uart == serial and 0x482011b4 in pcs and CONOUT in pcs,
            'incomplete P2 entry, core, console, return or UART capture')
    offset = entries[0][1]
    require(serial[offset:returns[0]] == BODY and serial.count(BODY) == 1 and MENU in serial[returns[0]:],
            'P2 report or post-return menu missing')
    result = {'verdict': 'MISSING', 'efi_return_and_menu': True, 'scope': 'TCG calibration only; PCI call coverage not yet qualified'}
    if detailed:
        result.update(calls(history, offset))
    return result


def calls(history, offset):
    # ARM64 return RVAs from BLR in the accepted TCG PE. Inspect is entered once per handle.
    locate, inspect, opened, location, located, closed = (0x482012dc, 0x4820149c, 0x482014f0, 0x48201640,
                                                        0x48201678, 0x48201610)
    prefix = (0x48201000, 0x48201154, CONOUT, 0x482011a8, 0x48201094, 0x482011b4, locate)
    pair = (inspect, opened, location, located, closed)
    suffix = (0x482010fc, 0x48201154, CONOUT, 0x482011a8, 0x4820111c,
              0x48201154, CONOUT, 0x482011a8, 0x4820113c, RETURN)
    require(tuple(r[0] for r in history) == prefix+pair*2+suffix, 'unexpected P2 enumeration or console path')
    _, root, stack, _, _ = history[0]
    _, core, cstack, _, _ = history[5]
    _, query, qstack, _, _ = history[6]
    require(core[:2] == root[:2] and cstack == stack-0x60 and qstack == cstack-0x8d0 and
            core[30] == suffix[0] and query[30] == locate and query[0] == 0, 'P2 core or LocateHandle return')
    observed = []
    for i in (7, 12):
        _, r, base, _, start = history[i]
        require(r[2] == root[0] and r[0] and r[1] and r[3] not in (0, root[0]) and r[4] and
                r[5:7] == [0xffffffffffffffff, 0] and base == qstack and start == offset+19, 'P2 inspection inputs')
        require(history[i+2][1][0] and history[i+2][1][1] == r[4] and history[i+2][2] == base-0x80,
                'P2 GetLocation protocol or output pointer')
        for j, return_pc, delta in ((i+1, opened, 0x80), (i+3, located, 0xb0), (i+4, closed, 0x80)):
            _, ret, sp, _, uart = history[j]
            require(ret[0] == 0 and ret[30] == return_pc and sp == base-delta and uart == start, 'P2 protocol return edge')
        observed.append((r[0], r[1], r[3], history[i+2][1][0]))
    a, b = observed
    require(a[:2] == b[:2] and a[2] != b[2] and a[3] != b[3] and history[-10][1][0] == 7,
            'P2 repeated handle or wrong no-target status')
    for idx, start, stop in ((2, 0, 19), (19, 19, 31), (23, 31, 47)):
        _, regs, sp, _, pos = history[idx]
        _, ret, endsp, _, end = history[idx+1]
        require(regs[0] == history[2][1][0] != 0 and regs[30] == ret[30] == 0x482011a8 and ret[0] == 0 and
                sp == endsp and pos == offset+start and end == offset+stop, 'P2 console call or return evidence')
    return {'locate_handle_returns': 1, 'get_protocol_returns': 2, 'get_location_returns': 2, 'close_protocol_returns': 2,
            'conout_calls': 3, 'application_interval_non_console_trace_events': 0,
            'target_configuration_path_entered': False,
            'scope': 'TCG PCI I/O return edges for two non-target handles; no physical device or DMA evidence'}


def capture(work, args):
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
                lease.store(work/'console.log', serial)
            else:
                with (work/'console.log').open('xb'):
                    pass
            lease.store(work/'stop.txt', (reason+'\n').encode())
    require(reason == 'post-return menu candidate' and 0 < trace.stat().st_size <= LIMIT, 'P2 raw calibration failed: '+reason)
    return classify(bytes(serial), trace.read_bytes(), detailed=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    action = parser.add_mutually_exclusive_group()
    action.add_argument('--capture', action='store_true')
    action.add_argument('--replay', type=Path, metavar='PRIVATE_RUN')
    args = parser.parse_args()
    require(os.geteuid() != 0, 'P2 must not run as root')
    os.umask(0o077)
    image, qemu, fw = preflight()
    if args.replay:
        run = args.replay.resolve(strict=True)
        require(run.parent == ROOT/'build' and re.fullmatch(r'p2-calibration-[a-z0-9_]+', run.name), 'invalid private P2 trace path')
        lease.private(run)
        require(lease.checked(run/'synthetic/EFI/BOOT/BOOTAA64.EFI', 5120) == image, 'replay the matching TCG image only')
        trace = run/'device.log'
        require(trace.resolve() == trace and trace.is_file() and 0 < trace.stat().st_size <= LIMIT and
                lease.checked(run/'stop.txt', 100) == b'post-return menu candidate\n', 'incomplete private P2 capture')
        print(json.dumps(classify(lease.checked(run/'console.log', UART_LIMIT), trace.read_bytes(), detailed=True), sort_keys=True))
        return
    ready = shutil.disk_usage(ROOT/'build').free > START
    if not args.capture:
        print('PASS: pinned P2 TCG PE and firmware; guest not started; space sufficient:', ready)
        return
    require(ready, 'P2 requires more than 10 GiB + 80 MiB free; no guest started')
    work = Path(tempfile.mkdtemp(prefix='p2-calibration-', dir=ROOT/'build'))
    print('P2 private run:', work, flush=True)
    boot = work/'synthetic/EFI/BOOT'
    boot.mkdir(parents=True)
    lease.store(boot/'BOOTAA64.EFI', image)
    print(json.dumps(capture(work, command(work, qemu, fw)), sort_keys=True))


if __name__ == '__main__':
    main()
