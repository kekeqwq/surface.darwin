"""Diskless single-core EL1 FP/AdvSIMD controls in pinned QEMU virt."""
import json
import subprocess
import tempfile
from pathlib import Path

import efi
from lease import firmware
from r0 import require, sha
from sources import ROOT
from span_image import QEMU


def run(qemu, out, trap):
    obj, image = out/'boot.o', out/'boot.elf'
    subprocess.run([efi.CLANG/'clang', '--target=aarch64-none-elf',
                    *(['-DTRAP_CONTROL'] if trap else []), '-c', ROOT/'probe/virt_simd.S', '-o', obj],
                   check=True, timeout=20)
    subprocess.run([efi.LLD/'ld.lld', '-m', 'aarch64elf', '-Ttext=0x40080000', '-e', '_start',
                    obj, '-o', image], check=True, timeout=10)
    result = subprocess.run([qemu, '-machine', 'virt,accel=tcg,gic-version=3', '-cpu', 'cortex-a76',
                             '-smp', '1', '-m', '128', '-nodefaults', '-nic', 'none', '-display', 'none',
                             '-serial', 'stdio', '-monitor', 'none', '-kernel', image],
                            check=False, stdin=subprocess.DEVNULL, capture_output=True, timeout=10)
    expected = (b'SIMD TRAP EC=07 at first instruction\n' if trap else b'SIMD PASS both lanes\n')
    require(result.returncode == 0 and not result.stderr and result.stdout == expected,
            f'Unexpected result: {result.returncode}, {result.stdout[:256]!r}, {result.stderr[:256]!r}')
    return {'elf_sha256': sha(image), 'uart': result.stdout.decode().strip()}


def main():
    qemu, _ = firmware()
    require(sha(qemu) == QEMU, 'pinned Darwin QEMU only')
    build = Path(tempfile.mkdtemp(prefix='virt-simd-', dir=ROOT/'build'))
    report = {}
    for name, trap in (('enabled', False), ('disabled', True)):
        runs = []
        for i in range(2):
            folder = build/f'{name}-{i}'
            folder.mkdir()
            runs.append(run(qemu, folder, trap))
        require(runs[0] == runs[1], f'non-reproducible {name} run')
        report[name] = runs[0]
    (build/'verified.json').write_text(json.dumps(report, indent=2)+'\n')
    print(build)
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
