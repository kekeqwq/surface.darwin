"""Inspect the QEMU virt SMP model without booting a guest or touching media."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from denali_smp_contract import TARGET
from lease import firmware
from r0 import require, sha

QEMU_SHA = '9f230475f901fd2c1fe8d7cf2dd4b00bb909cfd256219efd702b35860a0f304d'
CASES = {
    'same-cluster': ('', 1, 2, 'hvc'),
    'cross-cluster': ('', 2, 1, 'hvc'),
    'cross-cluster-smc': (',virtualization=on', 2, 1, 'smc'),
}


def classify(affinities, clusters, conduit, case):
    require(case in CASES, 'unknown QEMU SMP case')
    _, n, _, method = CASES[case]
    require(affinities == (0, 1) and clusters == tuple(f'cluster{i}' for i in range(n)) and
            conduit == method, 'unexpected QEMU topology or PSCI conduit')
    target = TARGET['same-cluster' if case == 'same-cluster' else 'cross-cluster']
    return {'cpu_map_clusters': list(clusters), 'virt_fdt_affinities': list(map(hex, affinities)),
            'virt_psci': conduit, 'denali_target': hex(target),
            'denali_affinity_match': affinities[1] == target, 'denali_psci_match': conduit == 'smc'}


def inspect(qemu, fdtget, run, case):
    properties, n, cores, _ = CASES[case]
    fdt = run/f'{case}.dtb'
    subprocess.run([qemu, '-machine', f'virt,gic-version=3{properties},dumpdtb={fdt}',
                    '-accel', 'tcg', '-cpu', 'cortex-a710', '-smp',
                    f'2,sockets=1,clusters={n},cores={cores},threads=1', '-m', '1024',
                    '-nodefaults', '-nic', 'none', '-display', 'none', '-serial', 'none', '-monitor', 'none'],
                   stdin=subprocess.DEVNULL, check=True, timeout=20)

    def prop(path, name):
        return subprocess.check_output([fdtget, '-t', 'x', fdt, path, name], text=True, timeout=5).split()

    def children(path):
        return tuple(sorted(subprocess.check_output([fdtget, '-l', fdt, path], text=True, timeout=5).splitlines()))

    cpus = [p for p in children('/cpus') if p.startswith('cpu@')]
    affinity = tuple(int(''.join(f'{int(cell, 16):08x}' for cell in prop(f'/cpus/{p}', 'reg')), 16) for p in cpus)
    conduit = subprocess.check_output([fdtget, fdt, '/psci', 'method'], text=True, timeout=5).strip()
    report = classify(affinity, children('/cpus/cpu-map/socket0'), conduit, case)
    gic = tuple(int(x, 16) for x in prop('/intc@8000000', 'reg'))
    irqs = tuple(int(x, 16) for x in prop('/timer', 'interrupts'))
    require(gic == (0, 0x8000000, 0, 0x10000, 0, 0x80a0000, 0, 0xf60000) and
            irqs[:12] == (1, 13, 4, 1, 14, 4, 1, 11, 4, 1, 10, 4) and
            irqs[12:] == ((1, 12, 4) if properties else ()), 'unexpected GIC or timer fixture')
    return {**report, 'virt_gicr': ['0x80a0000', '0xf60000'], 'virtual_timer_intid': 16+irqs[7],
            'timer_intids': [16+index for index in irqs[1::3]]}


def main():
    qemu, _ = firmware()
    fdtget = shutil.which('fdtget')
    require(sha(qemu) == QEMU_SHA and fdtget is not None and os.geteuid() != 0, 'pinned QEMU and fdtget required')
    with tempfile.TemporaryDirectory(prefix='denali-virt-smp-') as tmp:
        report = {key: inspect(qemu, fdtget, Path(tmp), key) for key in CASES}
    print(json.dumps({'qemu_sha256': QEMU_SHA, 'scope': 'QEMU-generated FDT only; no guest executed',
                      'cases': report}, indent=2))


if __name__ == '__main__':
    main()
