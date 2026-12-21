"""Offline Denali single-CPU topology check. Produces no bootable payload or staged ADT."""
import argparse
import hashlib
import importlib.util
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import adt
import guard
from r0 import CORE, require, sha, toml
from sources import ROOT, check

EVIDENCE = ROOT/'evidence/denali-single-adt.json'
MEM = 6 << 30
# Linux reports this larger bank, not UEFI ownership. The template uses only its first 6 GiB.
BANK = 0x880000000
END = 0xc00000000
AFFINITIES = [n//4 << 16 | (n%4) << 8 for n in range(12)]
FDT_CPU = [f'/cpus/cpu@{affinity:x}' for affinity in AFFINITIES]
DROPPED = {'/psci', *(f'/cpus/cpu{n}' for n in range(1, 12))}
OPTIONS = {'payload': {'adt': {'owned_memory_size': MEM, 'owned_memory_excluded_ranges': 64,
                              'owned_memory_outside_ranges': 64, 'loader_inputs': True}}}
CHOSEN = {'name', 'random-seed', 'dram-base', 'dram-size', 'nvram-bank-size', 'nvram-bank-count', 'nvram-current-bank',
          'nvram-proxy-data', 'darwinboot-memory-size', 'darwinboot-memory-excluded', 'darwinboot-memory-outside',
          'darwinboot-loader-inputs'}


def flatten(root):
    result = {}
    def visit(node, parent):
        path = parent+'/'+node.name if parent is not None else ''
        require(path not in result, 'duplicate FDT path')
        result[path] = dict(node.properties)
        for child in node.children:
            visit(child, path)
    visit(root, None)
    return result


def fdt_delta(original, projected):
    require(original.keys() == projected.keys(), 'unexpected FDT namespace change')
    expected = {**original}
    for path in FDT_CPU:
        item = original[path]
        a = int(path.rsplit('@', 1)[1], 16)
        require(item['reg'] == struct.pack('>2I', 0, a) and item['compatible'] == b'qcom,oryon\0' and
                item['device_type'] == b'cpu\0' and 'status' not in item, 'unexpected Denali source CPU')
        if a:
            expected[path] = {**item, 'status': b'disabled\0'}
    require(expected == projected, 'FDT delta is not exactly eleven disabled secondaries')


def validate(many, single):
    adt.validate(many)
    require(DROPPED <= many.keys() and single == {k: v for k, v in many.items() if k not in DROPPED},
            'ADT delta must be limited to secondary CPUs and PSCI')
    require([k for k in single if k.startswith('/cpus/')] == ['/cpus/cpu0'] and
            [k for k in single if k.startswith('/arm-io/')] == ['/arm-io/intc'], 'unexpected nodes')
    cpu = single['/cpus/cpu0']
    require(cpu == {'name': b'cpu0\0', 'reg': bytes(4), 'state': b'running\0', 'device_type': b'cpu\0',
                    'compatible': b'qcom,oryon\0', 'timebase-frequency': struct.pack('<I', 19200000)}, 'boot CPU fields')
    chosen = single['/chosen']
    require(chosen.keys() == CHOSEN and chosen['random-seed'] == bytes(256) and
            chosen['darwinboot-memory-excluded'] == chosen['darwinboot-memory-outside'] == bytes(1024) and
            chosen['darwinboot-loader-inputs'] == bytes(64) and
            BANK+MEM < END and single['/chosen/memory-map'] == {'name': b'memory-map\0'}, 'unexpected handoff input')
    guard.volatile_proxy(chosen)
    require({k for k in single if k.startswith('/chosen/')} == {'/chosen/memory-map', '/chosen/manifest-properties'} and
            single['/chosen/manifest-properties'] == {'name': b'manifest-properties\0'}, 'no startup policy or media payload')
    return {'cpu_count': 1, 'psci_exported': False, 'gic_phandle_verified': True, 'gic_redistributor_stride': 262144,
            'clock_hz': 19200000, 'declared_window_bytes': MEM, 'empty_excluded_slots': 64, 'empty_outside_slots': 64,
            'empty_loader_input_records': 2, 'hardware_exports': ['intc'], 'payloads': [],
            'runtime_variables': False, 'firmware_map_verified': False, 'hardware': False, 'root_authorization': False}


def projection(tmp):
    sp = check('sp11')/'unixnu/sp11'
    require(check('core') == CORE, 'unexpected core checkout')
    candidate = check('phandle')/'scripts/unixnu/devicetree.py'
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(CORE/'scripts'))
    module = importlib.util.spec_from_file_location('unixnu.denali_single_candidate', candidate)
    generator = importlib.util.module_from_spec(module)
    sys.modules[module.name] = generator
    module.loader.exec_module(generator)
    src = sp/'dts/sp11_denali.dts'
    plan = toml(sp/'board.toml')['payload']['adt']
    require(int(plan['owned_memory_size'], 0) == MEM and plan['owned_memory_excluded_ranges'] ==
            plan['owned_memory_outside_ranges'] == 64 and plan['loader_inputs'] is True, 'Denali board template changed')
    compiled = {}
    for label in ('full', 'single'):
        path = tmp/(label+'.dts')
        tail = ''.join(f'\n&cpu{n} {{ status = "disabled"; }};\n' for n in range(1, 12)) if label == 'single' else ''
        path.write_bytes(src.read_bytes()+tail.encode('ascii'))
        dtb = path.with_suffix('.dtb')
        run = subprocess.run(['dtc', '-I', 'dts', '-O', 'dtb', '-o', dtb, path], stdin=subprocess.DEVNULL,
                             capture_output=True, check=True, timeout=10)
        require(not run.stderr, 'unexpected DT diagnostics')
        compiled[label] = dtb
    fdt_delta(*(flatten(generator.read_fdt(p.read_bytes())) for p in compiled.values()))
    normalized = []
    for p in compiled.values():
        a, b = (generator.generate(p, OPTIONS) for _ in range(2))
        redacted = adt.normalized_adt(a)
        require(a != b and redacted == adt.normalized_adt(b), 'seed or template nondeterminism')
        normalized.append(redacted)
    report = {**validate(*(adt.decode(x) for x in normalized)), 'source_sha256': sha(src), 'generator_sha256': sha(candidate),
              'board_sha256': sha(sp/'board.toml'), 'normalized_single_adt_sha256': hashlib.sha256(normalized[1]).hexdigest(),
              'single_adt_bytes': len(normalized[1]),
              'scope': 'Host-only Denali topology projection. No loader payload, root policy, boot arguments, firmware or kernel execution.'}
    return report, normalized[1]


def validate_full(nodes):
    try:
        adt.validate(nodes)
    except KeyError as exc:
        raise ValueError(f'full ADT missing node/property: {exc}') from exc
    cpus = [nodes[k] for k in sorted((k for k in nodes if k.startswith('/cpus/')), key=lambda k: int(k.rsplit('/', 1)[1][3:]))]
    require(len(cpus) == 12, 'full ADT must export twelve CPUs')
    for n, cpu in enumerate(cpus):
        require(cpu['reg'] == struct.pack('<I', (n//4 << 16) | ((n%4) << 8)), f'cpu{n} affinity')
        require(cpu['compatible'] == b'qcom,oryon\0' and cpu['device_type'] == b'cpu\0', f'cpu{n} identity')
        require('status' not in cpu, f'cpu{n} must be enabled')
    require(nodes['/psci'].get('method') == b'smc\0', 'PSCI node')
    require('/arm-io/intc' in nodes, 'GIC intc')  # GIC reg/stride/phandle checked by adt.validate
    return {'cpu_count': 12, 'clusters': 3, 'psci_exported': True, 'gic_phandle_verified': True,
            'gic_redistributor_stride': 262144, 'clock_hz': 19200000, 'declared_window_bytes': MEM,
            'hardware_exports': ['intc', 'psci'], 'payloads': [], 'runtime_variables': False,
            'firmware_map_verified': False, 'hardware': False, 'root_authorization': False}


def full_projection(tmp):
    report, _ = projection(tmp)
    # Regenerate the full (enabled) variant deterministically and keep only its
    # normalized form: the live build patches dram-size and the random seed in
    # place, exactly as field_adt does for the single-CPU ADT.
    sp = check('sp11')/'unixnu/sp11'
    candidate = check('phandle')/'scripts/unixnu/devicetree.py'
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(CORE/'scripts'))
    module = importlib.util.spec_from_file_location('unixnu.denali_full_candidate', candidate)
    generator = importlib.util.module_from_spec(module)
    sys.modules[module.name] = generator
    module.loader.exec_module(generator)
    path = tmp/'full.dts'
    path.write_bytes((sp/'dts/sp11_denali.dts').read_bytes())
    dtb = path.with_suffix('.dtb')
    run = subprocess.run(['dtc', '-I', 'dts', '-O', 'dtb', '-o', dtb, path], stdin=subprocess.DEVNULL,
                         capture_output=True, check=True, timeout=10)
    require(not run.stderr, 'unexpected DT diagnostics')
    a, b = (generator.generate(dtb, OPTIONS) for _ in range(2))
    redacted = adt.normalized_adt(a)
    require(a != b and redacted == adt.normalized_adt(b), 'full ADT seed nondeterminism')
    return {**validate_full(adt.decode(redacted)), 'source_sha256': sha(sp/'dts/sp11_denali.dts'),
            'generator_sha256': sha(candidate), 'board_sha256': sha(sp/'board.toml'),
            'normalized_full_adt_sha256': hashlib.sha256(redacted).hexdigest(),
            'full_adt_bytes': len(redacted),
            'scope': 'Host-only Denali 12-CPU topology. No loader payload, root policy, boot arguments, firmware or kernel execution.'}, redacted


def audit(tmp):
    return projection(tmp)[0]


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--record', action='store_true')
    args = parser.parse_args()
    require(os.geteuid() != 0 and EVIDENCE.resolve() == EVIDENCE and
            not (args.record and os.path.lexists(EVIDENCE)), 'local audit, no existing evidence overwrite')
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix='denali-single-adt-') as d:
        data = (json.dumps(audit(Path(d)), indent=2, sort_keys=True)+'\n').encode()
    if args.record:
        with EVIDENCE.open('xb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
    require(EVIDENCE.read_bytes() == data, 'single CPU topology evidence drift')
    print('PASS: the Denali template exports CPU0 and GIC only; no media, PSCI or runtime test')


if __name__ == '__main__':
    main()
