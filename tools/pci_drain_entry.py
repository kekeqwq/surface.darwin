"""Build and inspect standalone ARM64 drain-entry EFI images (Denali + TCG)."""
import argparse
import json
import os
import re
import struct
import subprocess
import tempfile
from pathlib import Path

import efi
import host
import pci_drain
import pci_identity
from r0 import require, sha
from sources import ROOT, check

import probe

SOURCE = ROOT/'probe/pci_drain_entry.c'
TEST = ROOT/'tests/pci_drain_entry.c'
EVIDENCE = ROOT/'evidence/pci-drain-entry-build.json'
CC = pci_identity.CC
BASES = {'denali': 0x140000000, 'tcg': 0x48200000}


def inspect(path, base):
    raw = path.read_bytes()
    report = probe.inspect(raw)
    pe, = struct.unpack_from('<I', raw, 60)
    opt = pe+24
    preferred, = struct.unpack_from('<Q', raw, opt+24)
    virtual, = struct.unpack_from('<I', raw, opt+56)
    require(report['entry_rva'] == '0x1000' and preferred == base and virtual < 0x10000,
            'drain PE entry or bounds')
    layout = (path.with_suffix('.map')).read_text()
    target = re.findall(r'\sdenali_pci_drain\s+([0-9a-fA-F]{16})', layout)
    require(len(target) == 1, 'drain core symbol in map')
    asm = probe.run(efi.LLVM/'llvm-objdump', '-d', '--no-show-raw-insn', path)
    require(re.findall(r'\bmrs\s+x\d+, (\w+)', asm) == ['CurrentEL', 'MIDR_EL1', 'CNTFRQ_EL0'] and
            not re.search(r'\b(?:br|msr|smc|svc|hvc|wfi|wfe|dc|ic|sys|tlbi)\s', asm),
            'drain unexpected branch or machine operation')
    require(len(re.findall(r'\bbl\s+0x?0*' + format(int(target[0], 16), 'x') + r'\b', asm)) == 1,
            'missing unique drain call')
    return {**report, 'mapped_bytes': virtual}


def build(tmp):
    known = json.loads(pci_drain.EVIDENCE.read_text())
    require(sha(pci_drain.SOURCE) == known['project_inputs']['probe/pci_drain.c'] and
            sha(pci_drain.HEADER) == known['project_inputs']['probe/pci_drain.h'],
            'PCI drain evidence mismatch')
    include = check('edk2')/'MdePkg/Include'
    headers = ['-isystem', include, '-isystem', include/'AArch64', '-fshort-wchar']
    env = {**os.environ, 'LC_ALL': 'C'}

    def run(cmd, cwd):
        return subprocess.check_output(cmd, cwd=cwd, env=env, stdin=subprocess.DEVNULL, text=True, timeout=25).strip()

    result = {}
    for profile, base in BASES.items():
        macros = ['-DDRAIN_TCG=1'] if profile == 'tcg' else []
        executable = tmp/('host-'+profile)
        run([CC, *host.CFLAGS, *headers, *macros, TEST, '-o', executable], tmp)
        require(run([executable], tmp) == 'PASS: drain wrapper CPU, all result labels, console failure and no identifier disclosure',
                'drain host wrapper')
        print(profile, 'mock platform, status labels and console failures passed', flush=True)
        previous = None
        for i in range(2):
            work = tmp/(profile+str(i))
            work.mkdir()
            run([CC, *probe.CROSS, *headers, *macros, SOURCE, '-o', 'entry.obj'], work)
            run([CC, *probe.CROSS, *headers, pci_drain.SOURCE, '-o', 'drain.obj'], work)
            run([CC, *probe.CROSS, *headers, pci_identity.SOURCE, '-o', 'identity.obj'], work)
            require(run([efi.LLVM/'llvm-nm', '--undefined-only', work/'entry.obj'], work).split() ==
                    ['U', 'denali_pci_drain'], 'wrong drain wrapper imports')
            run([efi.LLD/'lld-link', *probe.LINK[:-3], f'/base:{base:#x}', '/map:'+profile+'.map', '/out:'+profile+'.efi',
                 'entry.obj', 'drain.obj', 'identity.obj'], work)
            report = inspect(work/(profile+'.efi'), base)
            candidate = (work/(profile+'.efi')).read_bytes()
            require(previous is None or previous == candidate and report == result[profile], 'drain EFI rebuild mismatch')
            previous, result[profile] = candidate, report
    require(result['denali']['sha256'] != result['tcg']['sha256'], 'mixed drain profiles')
    return {'inputs': {str(p.relative_to(ROOT)): sha(p) for p in (SOURCE, TEST, pci_drain.SOURCE, pci_drain.HEADER,
                                                                  pci_identity.SOURCE, pci_identity.HEADER)},
            'drain_evidence_sha256': sha(pci_drain.EVIDENCE), 'images': result,
            'host_wrapper_sanitizers': ['address', 'undefined'], 'rebuilds_per_profile': 2, 'hardware': False, 'tcg': False,
            'scope': 'Linked PE/COFF and host mocks only; two isolated builds, neither booted or staged; no hardware qualification.'}


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    action = parser.add_mutually_exclusive_group()
    action.add_argument('--record', action='store_true')
    action.add_argument('--export-denali-manual', action='store_true', help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.export_denali_manual:
        parser.error('retired drain probe: field export disabled; the old status read is not NVMe BAR0 CSTS')
    require(os.geteuid() != 0 and EVIDENCE.resolve() == EVIDENCE and
            not (args.record and os.path.lexists(EVIDENCE)), 'non-root and exclusive output only')
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix='denali-drain-entry-') as path:
        tmp = Path(path).resolve()
        report = build(tmp)
        data = (json.dumps(report, indent=2, sort_keys=True)+'\n').encode()
        if args.record:
            with EVIDENCE.open('xb') as file:
                file.write(data)
                file.flush()
                os.fsync(file.fileno())
        require(EVIDENCE.read_bytes() == data, 'drain entry build evidence drift')
    print('PASS: historical drain build verification only; no export or EFI execution')


if __name__ == '__main__':
    main()
