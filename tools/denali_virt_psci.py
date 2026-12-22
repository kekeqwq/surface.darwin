"""Fresh HVC/SMC PSCI CPU_ON controls in a private, diskless TCG guest."""
import argparse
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


TIMER = b'VIRT IRQ CPU=1 PPI=27\n'
SELF_IPI = b'VIRT IRQ CPU=1 SELF SGI=0\n'
IRQ_EXPECTED = TIMER + SELF_IPI + b'VIRT IRQ CPU=1 SGI=0; CPU=0 SGI=0\n'
NEGATIVE = {'SKIP_VIRT_TIMER': b'VIRT FAIL IRQ\n',
            'SKIP_VIRT_SELF_IPI': TIMER + b'VIRT FAIL SELF SGI\n',
            'SKIP_VIRT_REPLY': TIMER + SELF_IPI + b'VIRT FAIL RETURN SGI; CPU=1 RECEIVED SGI=0\n'}


def check_output(data, *, irq=False):
    require(data == EXPECTED + (IRQ_EXPECTED if irq else b''),
            'unexpected CPU_ON/IRQ observation: '+repr(data[:512]))


def run(qemu, path, smc, *, irq=False, suppress=None):
    require(not (smc and irq) and (suppress is None or (irq and suppress in NEGATIVE)),
            'IRQ control uses the HVC EL1 fixture')
    obj, image = path/'boot.o', path/'boot.elf'
    subprocess.run([efi.CLANG/'clang', '--target=aarch64-none-elf', '-c',
                    *(['-DPSCI_SMC'] if smc else []), *(['-DPSCI_IRQ'] if irq else []),
                    *([f'-D{suppress}'] if suppress else []), ROOT/'probe/denali_virt_psci.S', '-o', obj],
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
    if suppress:
        require(result.stdout == EXPECTED+NEGATIVE[suppress], 'IRQ negative did not fail as expected: '+repr(result.stdout))
    else:
        check_output(result.stdout, irq=irq)
    return {'elf_sha256': sha(image), 'uart': result.stdout.decode().splitlines()}


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--irq', action='store_true', help='exercise PPI 27 and SGI0 on the HVC EL1 fixture')
    args = parser.parse_args()
    qemu, _ = firmware()
    require(os.geteuid() != 0 and sha(qemu) == QEMU_SHA, 'non-root, pinned QEMU only')
    os.umask(0o077)
    build = Path(tempfile.mkdtemp(prefix='smp-virt-psci-', dir=ROOT/'build'))
    print(build, flush=True)
    summary = {}
    for conduit in (('hvc',) if args.irq else ('hvc', 'smc')):
        results = []
        for i in range(2):
            path = build/f'{conduit}-{i}'
            path.mkdir()
            results.append(run(qemu, path, conduit == 'smc', irq=args.irq))
        require(results[0] == results[1], 'non-reproducible PSCI control')
        summary[conduit] = results[0]
    scope = ('Freestanding TCG EL1 timer and SGI delivery; no XNU or Denali runtime' if args.irq else
             'Freestanding TCG CPU_ON/secondary execution, no XNU, IRQ or Denali runtime')
    report = {'scope': scope,
              'cases': summary}
    if args.irq:
        controls = report['negative_controls'] = {}
        for suppress in NEGATIVE:
            path = build/suppress.lower()
            path.mkdir()
            controls[suppress] = run(qemu, path, False, irq=True, suppress=suppress)
    (build/'verified.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
