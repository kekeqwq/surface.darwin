"""Build P1 twice, test Denali against mock services and optionally trace four isolated EDK2 returns."""
import argparse
import hashlib
import json
import os
import re
import selectors
import shutil
import signal
import stat
import struct
import subprocess
import tempfile
import time
from pathlib import Path

import efi
import host
import lease_trace as trace
from r0 import SP, require, sha, toml
from sources import PINS, ROOT, check

import probe

OUT = ROOT/'build/p1'
EVIDENCE = ROOT/'evidence/p1.json'
TEST = ROOT/'tests/lease.c'
SOURCE = probe.SRC/'lease.c'
FIRMWARE = {'edk2-aarch64-code.fd': '47765fe344818cbc464b1c14ae658fb4b854f5c2ceffa982411731eb4865594d',
            'edk2-arm-vars.fd': 'b3b855c5a80310168051164986855692d1bdb06e67619856177965cd87c6774f'}
CC = '/usr/bin/clang'
LINK = efi.LLD/'lld-link'


def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def private(path):
    info = path.lstat()
    require(path.resolve(strict=True) == path and info.st_uid == os.getuid() and stat.S_ISDIR(info.st_mode) and
            stat.S_IMODE(info.st_mode) == 0o700, 'private P1 work directory required')


def checked(path, limit):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= limit and info.st_nlink == 1 and info.st_uid == os.getuid() and
            stat.S_IMODE(info.st_mode) == 0o400, 'unexpected P1 artifact')
    return path.read_bytes()


def store(path, data):
    with path.open('xb') as f:
        f.write(data)
        f.flush()
        os.fchmod(f.fileno(), 0o400)
        os.fsync(f.fileno())
    require(checked(path, len(data)) == data, 'P1 write/readback mismatch')


def inputs():
    h = check('edk2')/'MdePkg/Include'
    db = check('DarwinBoot')/'DarwinBootPkg/Driver'
    check('sp11')
    board = toml(SP/'board.toml')['payload']['adt']
    filesets = json.loads((ROOT/'evidence/xnu.json').read_text())['filesets']
    source = (db/'DarwinBoot.c').read_text()
    require(int(board['owned_memory_size'], 0) == 6 << 30 and board['owned_memory_excluded_ranges'] == 64 and
            filesets['c2']['base'] == '0xfffffff007004000' and '#define BLOCK_SIZE   SIZE_2MB' in source and
            'Candidate = ALIGN_VALUE (Descriptor->PhysicalStart, BLOCK_SIZE) + (Kernel->Base & (BLOCK_SIZE - 1));' in source and
            'AllocatePages (AllocateAddress, EfiLoaderCode, EFI_SIZE_TO_PAGES (WindowSize), &Candidate)' in source and
            'AllocatePages (AllocateAddress, EfiLoaderCode, EFI_SIZE_TO_PAGES (HeadSize), &Candidate)' in source,
            'P1 window no longer models the fixed loader and fileset')
    return ['-isystem', h, '-isystem', h/'AArch64', '-isystem', db], {
        'pins': {name: PINS[name][1] for name in ('edk2', 'DarwinBoot', 'sp11')},
        'sha256': {name: sha(path) for name, path in [('probe/lease.c', SOURCE), ('probe/map.h', probe.SRC/'map.h'),
                   ('tests/lease.c', TEST), ('BootVideo.h', db/'BootVideo.h'), ('DarwinBoot.c', db/'DarwinBoot.c'),
                   ('board.toml', SP/'board.toml')]}}


def inspect(folder, name):
    image = folder/'lease.efi'
    data = image.read_bytes()
    report = probe.inspect(data)
    table = (folder/'lease.map').read_text()
    optional = struct.unpack_from('<I', data, 60)[0]+24
    preferred, = struct.unpack_from('<Q', data, optional+24)
    size, = struct.unpack_from('<I', data, optional+56)
    require(preferred == (0x140000000 if name == 'denali' else trace.BASE) and size == 0x25000 and size <= 256 << 10 and
            int(report['entry_rva'], 16) == trace.ENTRY and (b'DENALI-P1 '+name.upper().encode()+b' ENTER\r\n\0') in data,
            'wrong P1 image, placement or entry')
    for sym, rva in {'efi_main': trace.ENTRY, 'services': trace.SERVICES[name], 'graphics': 0x3000,
                     'buffer': 0x3010, 'descriptors': 0x3018}.items():
        values = re.findall(rf'\s{sym}\s+([a-fA-F0-9]{{16}})\s+entry\.obj', table)
        require(len(values) == 1 and int(values[0], 16) == preferred+rva, 'P1 map symbol: '+sym)
    require(probe.run(efi.LLVM/'llvm-nm', '--undefined-only', folder/'entry.obj').split() == ['U', '__ImageBase'],
            'unexpected P1 object dependency')
    dis = probe.run(efi.LLVM/'llvm-objdump', '-d', '--no-show-raw-insn', image)
    edges = [(int(pc, 16)-preferred+4, int(reg)) for pc, reg in
             re.findall(r'^([a-f0-9]+):\s+blr\s+x(\d+)$', dis, re.MULTILINE)]
    require(edges == list(zip(trace.RETURNS[name], (8, 8, 8, 8, 9, 10, 8), strict=True)) and
            len(edges) == len(re.findall(r'\bblr\b', dis)) and not re.search(r'\b(br|msr|smc|hvc|svc|wfi|wfe|sys|dc|ic)\s', dis) and
            re.findall(r'\bmrs\s+x\d+, (\w+)', dis) == ['CurrentEL', 'CNTFRQ_EL0', 'MIDR_EL1', 'CNTVCT_EL0', 'CNTVCT_EL0'],
            'unexpected P1 dispatch or system instruction')
    require(data.count(bytes.fromhex('dea94290dc23384a96fb7aded080516a')) == 1 and
            data.count(struct.pack('<Q', preferred+0x3018)) == 1, 'GOP GUID or descriptor relocation')
    return data, {**report, 'mapped_bytes': size, 'indirect_call_sites': len(edges)}


def build(tmp):
    includes, record = inputs()
    subprocess.run([CC, *host.CFLAGS, '-fshort-wchar', *includes, TEST, '-o', 'host'], cwd=tmp, check=True, timeout=45)
    result = probe.run(tmp/'host')
    require(result == 'PASS: 148 Denali memory trials, four strides, exact release and refusal controls', 'P1 host controls')
    print(result)
    images, reports = {}, {}
    for name in ('denali', 'tcg'):
        tcg = name == 'tcg'
        for idx in (0, 1):
            cwd = tmp/(name+str(idx))
            cwd.mkdir()
            subprocess.run([CC, *probe.CROSS, *includes, *(['-DP1_TCG=1'] if tcg else []), SOURCE, '-o', 'entry.obj'],
                           cwd=cwd, check=True, timeout=30)
            subprocess.run([LINK, *probe.LINK[:-3], *([f'/base:{trace.BASE:#x}'] if tcg else []),
                            '/map:lease.map', '/out:lease.efi', 'entry.obj'], cwd=cwd, check=True, timeout=30)
            data, report = inspect(cwd, name)
            require(images.setdefault(name, data) == data and reports.setdefault(name, report) == report, 'P1 rebuild mismatch')
        print('P1', name, report['bytes'], report['sha256'])
    require(images['denali'] != images['tcg'] and inputs() == (includes, record), 'mixed P1 inputs')
    return images, {**record, 'images': reports, 'cc': probe.run(CC, '--version').splitlines()[0],
                    'lld': probe.run(LINK, '--version'), 'sanitizers': ['address', 'undefined'], 'host_trials': 148,
                    'denali_request_bytes': 6 << 30, 'tcg_request_bytes': 256 << 20, 'window_offset_mod_2m': 16384}


def firmware():
    qemu = Path(shutil.which('qemu-system-aarch64') or 'missing').resolve(strict=True)
    share = qemu.parents[1]/'share/qemu'
    require('QEMU_SHARE' not in os.environ and '11.1.2' in probe.run(qemu, '--version').splitlines()[0] and
            all(digest(share/name) == h for name, h in FIRMWARE.items()), 'different QEMU or EDK2 fixture')
    return qemu, share


def command(tmp, case, image):
    private(tmp)
    require(not any(tmp.iterdir()) and case in trace.CASES, 'empty private workspace and fixed P1 case required')
    require(isinstance(image, bytes) and len(image) == 6144 and
            b'DENALI-P1 '+trace.profile(case).upper().encode()+b' ENTER\r\n\0' in image, 'wrong P1 test image')
    qemu, share = firmware()
    boot = tmp/'synthetic/EFI/BOOT'
    boot.mkdir(parents=True)
    store(boot/'BOOTAA64.EFI', image)
    cmd = probe.tcg_args(tmp, case != 'headless', 384 if case == 'short' else 768)
    require(cmd == [qemu, '-machine', 'virt,accel=tcg,gic-version=3', '-cpu', 'cortex-a76', '-smp', '1',
                    '-m', '384' if case == 'short' else '768', '-nodefaults', '-no-reboot', '-display', 'none',
                    '-monitor', 'none', '-serial', 'stdio', '-nic', 'none',
                    '-drive', f'if=pflash,unit=0,format=raw,readonly=on,file={share}/edk2-aarch64-code.fd',
                    '-drive', 'if=pflash,unit=1,format=raw,file=vars.fd',
                    '-drive', 'if=none,id=esp,format=raw,readonly=on,file=fat:synthetic',
                    '-device', 'virtio-blk-pci,drive=esp', *([] if case == 'headless' else ['-device', 'ramfb'])] and
            digest(tmp/'vars.fd') == FIRMWARE['edk2-arm-vars.fd'], 'P1 requires isolated TCG and disposable variables')
    cmd[cmd.index('-cpu')+1] = 'cortex-a76,cntfrq=19200000'
    cmd.extend(['-D', 'device.log', '-d', 'cpu,nochain', '-dfilter', ','.join(f'{v:#x}+4' for v in trace.points(case).values())])
    for event in trace.EVENTS:
        cmd.extend(['-trace', 'enable='+event])
    return cmd


def capture(tmp, cmd):
    data = bytearray()
    done = False
    deadline = time.monotonic()+40
    with subprocess.Popen(cmd, cwd=tmp, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as proc, \
            selectors.DefaultSelector() as selector:
        try:
            selector.register(proc.stdout, selectors.EVENT_READ)
            while time.monotonic() < deadline and len(data) <= 128 << 10:
                if not selector.select(1):
                    if b'DENALI-P1 DONE\r\n' in data and b'BdsDxe: starting Boot0000 "UiApp"' in data:
                        done = True
                        break
                elif part := os.read(proc.stdout.fileno(), 8192):
                    data.extend(part)
                else:
                    break
                if (tmp/'device.log').stat().st_size > 16 << 20 or shutil.disk_usage(tmp).free <= 10 << 30:
                    break
        finally:
            proc.kill()
            proc.wait(timeout=10)
    require((tmp/'device.log').stat().st_size <= 16 << 20, 'P1 capture too large')
    return (tmp/'device.log').read_bytes(), bytes(data), done and proc.returncode == -signal.SIGKILL


def exercise(tmp, logs, case, image, replay):
    private(logs)
    console, devices, stamp = [logs/(case+s) for s in ('-console.log', '-device.log', '.json')]
    if replay:
        data, serial = checked(devices, 16 << 20), checked(console, 128 << 10)
    else:
        work = tmp/case
        work.mkdir(mode=0o700)
        cmd = command(work, case, image)
        data, serial, done = capture(work, cmd)
        store(devices, data)
        store(console, serial)
        require(done and checked(work/'synthetic/EFI/BOOT/BOOTAA64.EFI', len(image)) == image,
                'P1 did not return to an idle boot manager or the test image changed')
    report, observations = trace.verify(case, data, serial)
    record = {'case': case, 'image': hashlib.sha256(image).hexdigest(), 'console': sha(console), 'device': sha(devices),
              'observations': observations, 'firmware': FIRMWARE, 'profile': trace.profile(case)}
    raw = (json.dumps(record, indent=2, sort_keys=True)+'\n').encode()
    if not replay:
        store(stamp, raw)
    require(checked(stamp, 4096) == raw, 'P1 replay provenance mismatch')
    return {**report, 'firmware_observations': observations}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--tcg', action='store_true', help='run all four isolated firmware controls')
    group.add_argument('--replay', action='store_true', help='rebuild and recheck the four recorded traces')
    parser.add_argument('--record', action='store_true', help='only with --tcg; retain one complete fresh baseline')
    args = parser.parse_args()
    require(not args.record or args.tcg, 'record only a full new P1 TCG run')
    require(os.geteuid() != 0 and shutil.disk_usage(ROOT).free > 11 << 30 and OUT.resolve() == OUT, 'P1 user, space or directory')
    os.umask(0o077)
    OUT.mkdir(mode=0o700, exist_ok=True)
    private(OUT)
    baseline = OUT/'recorded'
    require(not args.record or not (baseline.exists() or baseline.is_symlink() or EVIDENCE.exists() or EVIDENCE.is_symlink()),
            'refuse to replace recorded P1 inputs')
    with tempfile.TemporaryDirectory(dir=OUT) as tmp:
        work = Path(tmp)
        images, compiled = build(work)
        if not args.record:
            require(json.loads(EVIDENCE.read_text())['build'] == compiled, 'P1 build evidence drift')
        if args.tcg or args.replay:
            logs = baseline if args.replay else Path(tempfile.mkdtemp(dir=OUT, prefix='run-'))
            print('private capture:', logs.name)
            runs = {case: exercise(work, logs, case, images[trace.profile(case)], args.replay) for case in trace.CASES}
            report = {'build': compiled, 'cases': runs, 'firmware': FIRMWARE, 'exit_boot_services': False, 'hardware': False,
                      'scope': 'Host Denali trials and generic UEFI only. Denali image refuses the TCG CPU. Only the separate '
                               'TCG build leases 256 MiB. No payload, variable services or storage protocols in the application. '
                               'Private firmware flash traffic outside the observed interval; not a no-persistence guarantee.'}
            text = json.dumps(report, sort_keys=True, indent=2)+'\n'
            if args.record:
                logs.rename(baseline)
                with EVIDENCE.open('x') as f:
                    f.write(text)
            require(EVIDENCE.read_text() == text, 'P1 firmware evidence drift')
            print('PASS: four P1 returns; 256 MiB allocated and released only in the isolated TCG build')
        candidate = OUT/'denali.efi'
        if not candidate.exists():
            store(candidate, images['denali'])
        require(checked(candidate, 256 << 10) == images['denali'], 'P1 candidate drift')
        print('PASS: build/p1/denali.efi reproduced; no Surface boot or deployment')


if __name__ == '__main__':
    main()
