"""Check the fixed PCIe6a drain observation on host mocks and as an ARM64 COFF object."""
import argparse
import hashlib
import json
import os
import re
import struct
import subprocess
import tempfile
from pathlib import Path

import efi
import host
from r0 import require, sha
from sources import PINS, ROOT, check

import probe

EVIDENCE = ROOT/'evidence/pci-drain-host.json'
SOURCE = ROOT/'probe/pci_drain.c'
HEADER = SOURCE.with_suffix('.h')
TEST = ROOT/'tests/pci_drain.c'
CC = '/usr/bin/clang'
# Indirect calls in the freestanding object: each loads a named function
# pointer from the verified Mu Boot Services or PCI I/O struct offset.
EDGE_OFFSETS = {0x30, 0x70, 0xb0, 0xf8, 0x118, 0x120}  # Pci.Read, GetLocation, LocateHandle, Stall, Open/CloseProtocol


def object_calls(path):
    raw = path.read_bytes()
    machine, nsec, _, symtab, nsyms, options, flags = struct.unpack_from('<2H3I2H', raw)
    require(machine == 0xaa64 and nsec == 6 and not (options or flags) and symtab+18*nsyms < len(raw), 'not ARM64 COFF')
    undefined = [line.split()[-1] for line in probe.run(efi.LLVM/'llvm-nm', '--undefined-only', path).splitlines() if line.split()]
    require(undefined == ['denali_pci_observe'], 'unexpected external symbols')
    functions = [line.split()[-1] for line in probe.run(efi.LLVM/'llvm-nm', '--defined-only', path).splitlines()
                 if line.split() and line.split()[-2] == 'T']
    require(functions == ['denali_pci_drain'], 'unexpected export or EFI entry point')
    dis = probe.run(efi.LLVM/'llvm-objdump', '-d', '--no-show-raw-insn', path)
    require(not re.search(r'\b(?:br|hlt|msr|mrs|hvc|smc|svc|ic|dc|tlbi|sys)\s', dis),
            'unexpected machine or system operation')
    last_load = None
    for line in dis.splitlines():
        if m := re.search(r'\bldr\s+x[89], \[x\d+, #(0x[0-9a-f]+)\]', line):
            last_load = int(m[1], 16)
        elif re.search(r'\bblr\s+x[89]', line):
            require(last_load in EDGE_OFFSETS, 'unknown indirect call')
            last_load = None
    return raw[:4]+bytes(4)+raw[8:]


def audit(temp):
    include = check('edk2')/'MdePkg/Include'
    headers = ['-isystem', include, '-isystem', include/'AArch64', '-fshort-wchar']
    flags = [*probe.CROSS, *headers]
    env = {**os.environ, 'LC_ALL': 'C'}
    result = []
    for filename in ('first.obj', 'repeat.obj'):
        obj = temp/filename
        subprocess.run([CC, *flags, SOURCE, '-o', obj], cwd=temp, env=env, stdin=subprocess.DEVNULL,
                       check=True, timeout=20)
        result.append(object_calls(obj))
    require(result[0] == result[1], 'different COFF objects outside the timestamp')
    output = temp/'host'
    subprocess.run([CC, *host.CFLAGS, *headers, TEST, SOURCE, ROOT/'probe/pci_identity.c', '-o', output],
                   cwd=temp, env=env, stdin=subprocess.DEVNULL, check=True, timeout=25)
    passed = subprocess.check_output([output], cwd=temp, env=env, stdin=subprocess.DEVNULL, text=True, timeout=15).strip()
    require(passed == 'PASS: 11 PCIe drain scenarios; identity first, capability chain, bounded CSTS.RDY polls, matched close; no writes',
            'wrong PCI drain host result')
    print(passed)
    project = {str(p.relative_to(ROOT)): sha(p) for p in (SOURCE, HEADER, TEST)}
    mu = {name: sha(include/name) for name in ('Protocol/PciIo.h', 'Uefi/UefiSpec.h', 'AArch64/ProcessorBind.h')}
    return {'scope': 'Host services mocked; unlinked ARM64 object only. No EFI run, physical controller, block I/O, DMA, or handoff.',
            'mu': PINS['edk2'][1], 'project_inputs': project, 'mu_headers': mu,
            'host_cases': 11, 'sanitizers': ['address', 'undefined'], 'handle_limit': 256,
            'required_segment': 6, 'polls_max': 200, 'stall_us': 500,
            'enumeration_without_connect': True,
            'coff_bytes': len(result[0]), 'coff_sha256_without_timestamp': hashlib.sha256(result[0]).hexdigest(),
            'external_symbols': ['denali_pci_observe'], 'repeated_object_match_without_timestamp': True,
            'efi_application': False, 'hardware': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--record', action='store_true', help='write the initial host-only summary; never overwrite it')
    args = parser.parse_args()
    require(os.geteuid() != 0 and EVIDENCE.resolve() == EVIDENCE, 'non-root local audit only')
    if args.record:
        require(not os.path.lexists(EVIDENCE), 'refusing to replace initial result')
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix='denali-pci-drain-') as d:
        report = audit(Path(d).resolve())
    raw = (json.dumps(report, indent=2, sort_keys=True)+'\n').encode()
    if args.record:
        with EVIDENCE.open('xb') as file:
            file.write(raw)
            file.flush()
            os.fsync(file.fileno())
    require(raw == EVIDENCE.read_bytes(), 'PCI drain host evidence drift')
    print('PASS: reproducible ARM64 object, no linked EFI or hardware access')


if __name__ == '__main__':
    main()
