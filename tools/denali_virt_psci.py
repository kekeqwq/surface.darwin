"""Fresh HVC/SMC PSCI CPU_ON controls in a private, diskless TCG guest."""
import json
import os
from pathlib import Path
import subprocess
import tempfile

from denali_smp_virt import QEMU_SHA
import efi
from lease import firmware
from r0 import require, sha
from sources import ROOT

EXPECTED = (b'VIRT INVALID_AFFINITY REJECTED\n'
            b'VIRT CPU_ON ACCEPTED\n'
            b'VIRT SECONDARY MPIDR=1 CONTEXT=5678\n')


def check_output(data):
    require(data == EXPECTED, 'unexpected CPU_ON observation: '+repr(data[:512]))


def run(qemu, path, smc):
    obj, image = path/'boot.o', path/'boot.elf'
    subprocess.run([efi.CLANG/'clang', '--target=aarch64-none-elf', '-c',
                    *(['-DPSCI_SMC'] if smc else []), ROOT/'probe/denali_virt_psci.S', '-o', obj],
                   check=True, timeout=20)
    subprocess.run([efi.LLD/'ld.lld', '-m', 'aarch64elf', '-Ttext=0x40080000', '-e', '_start', obj, '-o', image],
                   check=True, timeout=10)
    machine = 'virt,gic-version=3'+(',virtualization=on' if smc else '')
    result = subprocess.run([qemu, '-machine', machine, '-accel', 'tcg,thread=multi', '-cpu', 'cortex-a710',
                             '-smp', '2,sockets=1,clusters=2,cores=1,threads=1', '-m', '128', '-nodefaults',
                             '-nic', 'none', '-display', 'none', '-serial', 'stdio', '-monitor', 'none',
                             '-kernel', image], stdin=subprocess.DEVNULL, capture_output=True, timeout=12)
    (path/'uart.log').write_bytes(result.stdout)
    (path/'stderr.log').write_bytes(result.stderr)
    require(result.returncode == 0 and not result.stderr, 'unexpected QEMU exit')
    check_output(result.stdout)
    return {'elf_sha256': sha(image), 'uart': result.stdout.decode().splitlines()}


def main():
    qemu, _ = firmware()
    require(os.geteuid() != 0 and sha(qemu) == QEMU_SHA, 'non-root, pinned QEMU only')
    os.umask(0o077)
    build = Path(tempfile.mkdtemp(prefix='smp-virt-psci-', dir=ROOT/'build'))
    print(build, flush=True)
    summary = {}
    for conduit in ('hvc', 'smc'):
        results = []
        for i in range(2):
            path = build/f'{conduit}-{i}'
            path.mkdir()
            results.append(run(qemu, path, conduit == 'smc'))
        require(results[0] == results[1], 'non-reproducible PSCI control')
        summary[conduit] = results[0]
    report = {'scope': 'Freestanding TCG CPU_ON/secondary execution, no XNU, IRQ or Denali runtime',
              'cases': summary}
    (build/'verified.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
