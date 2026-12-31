"""Build only Denali P0; optional isolated TCG smoke test on an empty synthetic ESP."""
import argparse
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from host import CFLAGS
from sources import ROOT
from sources import check as check_source

SRC = ROOT / 'probe'
OUT = ROOT / 'build/p0'
CC = os.environ.get('CC', '/usr/bin/clang' if sys.platform == 'darwin' else 'clang')
CROSS = ['--target=aarch64-pc-windows-msvc', '-std=c11', '-Oz', '-Wall', '-Wextra', '-Werror',
         '-ffreestanding', '-fno-stack-protector', '-fno-builtin', '-mgeneral-regs-only', '-c']
LINK = ['/machine:arm64', '/subsystem:efi_application', '/entry:efi_main', '/nodefaultlib',
        '/dynamicbase', '/fixed:no', '/timestamp:0', '/map:p0.map', '/out:p0.efi', 'entry.obj']


def check(value, label):
    if not value:
        raise ValueError(label)


def run(*cmd):
    return subprocess.check_output(cmd, text=True, timeout=60).strip()


def inspect(image):
    """Check the linked PE32+ application, not just the compiler target."""
    pe = struct.unpack_from('<I', image, 60)[0]
    check(image[:2] == b'MZ' and image[pe:pe+4] == b'PE\0\0', 'PE signature')
    machine, count, stamp, _, _, size, flags = struct.unpack_from('<HHIIIHH', image, pe + 4)
    opt = pe + 24
    check(machine == 0xaa64 and stamp == 0 and not flags & 1 and flags & 2, 'ARM64 COFF')
    check(size >= 240 and struct.unpack_from('<H', image, opt)[0] == 0x20b, 'PE32+')
    check(struct.unpack_from('<H', image, opt+68)[0] == 10, 'not EFI_APPLICATION')
    check(struct.unpack_from('<I', image, opt+108)[0] == 16, 'directory count')
    entry = struct.unpack_from('<I', image, opt+16)[0]
    for index in (1, 9, 12, 13):  # imports, TLS, IAT, delayed imports
        check(not struct.unpack_from('<Q', image, opt+112+index*8)[0], 'unexpected runtime dependency')
    reloc, length = struct.unpack_from('<II', image, opt+112+5*8)
    sections = []
    for i in range(count):
        pos = opt + size + i * 40
        name, nbytes, rva, raw, start = struct.unpack_from('<8sIIII', image, pos)
        kind = struct.unpack_from('<I', image, pos+36)[0]
        name = name.rstrip(b'\0').decode()
        check(start + raw <= len(image) and not (kind & 0x20000000 and kind & 0x80000000), name)
        if name == '.text':
            check(kind & 0x20000000 and rva <= entry < rva + min(nbytes, raw), 'entry')
        if name == '.reloc':
            check(reloc == rva and 10 <= length <= min(raw, nbytes), 'relocation table')
            page, block_size, fixup = struct.unpack_from('<IIH', image, start)
            check(page and 10 <= block_size <= length and fixup >> 12 == 10, 'DIR64 relocation')
        sections.append(name)
    check(set(sections) == {'.text', '.rdata', '.data', '.reloc'} and count == 4, sections)
    return {'entry_rva': hex(entry), 'sections': sections, 'bytes': len(image),
            'sha256': hashlib.sha256(image).hexdigest()}


def build(work, *, cpu_features=False):
    work.mkdir()
    defines = ['-DDENALI_CPU_FEATURES=1'] if cpu_features else []
    subprocess.run([CC, *CROSS, *defines, SRC / 'entry.c', '-o', 'entry.obj'], cwd=work, check=True)
    subprocess.run(['lld-link', *LINK], cwd=work, check=True)
    return (work / 'p0.efi').read_bytes()


def tcg_args(tmp, graphics, ram_mib=512):
    """Only the temporary FAT directory and a private copy of firmware variables are exposed."""
    qemu = Path(shutil.which('qemu-system-aarch64') or 'missing').resolve(strict=True)
    share = Path(os.environ.get('QEMU_SHARE', str(qemu.parents[1] / 'share/qemu')))
    code = share / 'edk2-aarch64-code.fd'
    nvram = tmp / 'vars.fd'
    shutil.copyfile(share / 'edk2-arm-vars.fd', nvram)
    args = [qemu, '-machine', 'virt,accel=tcg,gic-version=3', '-cpu', 'cortex-a76', '-smp', '1', '-m', str(ram_mib),
            '-nodefaults', '-no-reboot', '-display', 'none', '-monitor', 'none', '-serial', 'stdio', '-nic', 'none',
            '-drive', f'if=pflash,unit=0,format=raw,readonly=on,file={code}',
            '-drive', 'if=pflash,unit=1,format=raw,file=vars.fd',
            '-drive', 'if=none,id=esp,format=raw,readonly=on,file=fat:synthetic',
            '-device', 'virtio-blk-pci,drive=esp']
    if graphics:
        args.extend(['-device', 'ramfb'])
    return args


def smoke(tmp, image, graphics, *, cpu_features=False):
    boot = tmp / 'synthetic/EFI/BOOT'
    boot.mkdir(parents=True)
    (boot / 'BOOTAA64.EFI').write_bytes(image)
    args = tcg_args(tmp, graphics)
    try:
        proc = subprocess.run(args, cwd=tmp, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, timeout=35, check=True)
        data = proc.stdout
    except subprocess.TimeoutExpired as stop:
        # The application returns to firmware, not a guest shutdown. subprocess kills and reaps QEMU.
        data = stop.stdout or b''
    console = re.sub(rb'\x1b\[[0-9;?]*[ -/]*[@-~]', b'', data).decode('ascii', 'replace')
    console = console.replace('\r', '')
    start = console.find('DENALI-P0 ENTER')
    print(console[start:start+440] if start >= 0 else console[-800:])
    markers = ['CNTFRQ=', 'MAP status=0x0 ', 'DENALI-P0 RETURN', 'DENALI-P0 DONE']
    if graphics:
        markers.extend(['GOP width=', 'HIGH single-run base=0x0 bytes=0x0 (no 6G run)'])
    else:
        markers.extend(['GOP unsupported, locate=', 'HIGH not evaluated'])
    check(start >= 0 and all(s in console[start:] for s in markers), 'TCG smoke failed')
    if cpu_features:
        registers = ('ID_AA64PFR0_EL1', 'ID_AA64ISAR0_EL1', 'ID_AA64MMFR0_EL1')
        block = '\n'.join([r'CPU FEATURES \(UEFI view\)', *(r + r'=0x[0-9a-f]{1,16}' for r in registers),
                           'CPU FEATURES END'])
        match = re.search(block, console[start:console.index('DENALI-P0 DONE', start)])
        check(match is not None, 'missing or malformed CPU feature readout')
        print(match.group(0))
    check('BdsDxe:' in console.split('DENALI-P0 DONE', 1)[1], 'no evidence of return to BDS')
    print('PASS: returned to generic firmware, not Surface acceptance')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tcg', action='store_true')
    parser.add_argument('--cpu-features', action='store_true', help='build separate read-only UEFI CPU probe')
    parser.add_argument('--abi', action='store_true', help='also compare P0 fields against pinned Mu_Basecore')
    args = parser.parse_args()
    if args.abi:
        headers = check_source('edk2') / 'MdePkg/Include'
        subprocess.run([CC, *CROSS[:-1], '-isystem', headers, '-isystem', headers / 'AArch64',
                        '-fsyntax-only', SRC / 'test_abi.c'], check=True, timeout=30)
        print('PASS: P0 ABI vs Mu_Basecore headers')
    with tempfile.TemporaryDirectory() as work:
        tmp = Path(work).resolve()
        subprocess.run([CC, *CFLAGS, SRC / 'test_map.c', '-o', 'test-map'], cwd=tmp, check=True)
        subprocess.run(['./test-map'], cwd=tmp, check=True)
        first = build(tmp / 'a', cpu_features=args.cpu_features)
        second = build(tmp / 'b', cpu_features=args.cpu_features)
        check(first == second, 'P0 rebuild mismatch')
        result = inspect(first)
        result['cc'] = subprocess.check_output([CC, '--version'], text=True).splitlines()[0]
        result['lld'] = subprocess.check_output(['lld-link', '--version'], text=True).strip()
        result['inputs'] = {name: hashlib.sha256((SRC / name).read_bytes()).hexdigest() for name in ('entry.c', 'map.h')}
        print(json.dumps(result, indent=2), flush=True)
        if args.tcg:
            smoke(tmp / 'ramfb', first, True, cpu_features=args.cpu_features)
            smoke(tmp / 'headless', first, False, cpu_features=args.cpu_features)
        output = OUT.with_name('cpu-features-efi') if args.cpu_features else OUT
        check(output.resolve() == output, 'refuse redirected output')
        output.mkdir(parents=True, exist_ok=True)
        for name in ('p0.efi', 'p0.map', 'p0.json'):
            check(not (output / name).is_symlink(), 'refuse symlink')
        (output / 'p0.efi').write_bytes(first)
        shutil.copyfile(tmp / 'a/p0.map', output / 'p0.map')
        (output / 'p0.json').write_text(json.dumps(result, indent=2) + '\n')


if __name__ == '__main__':
    main()
