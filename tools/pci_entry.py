"""Build and inspect standalone ARM64 P2 EFI images; optionally export Denali for manual launch."""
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
import pci_identity
from r0 import require, sha
from sources import ROOT, check

import probe

SOURCE = ROOT/'probe/pci_entry.c'
TEST = ROOT/'tests/pci_entry.c'
EVIDENCE = ROOT/'evidence/pci-entry-build.json'
EXPORT = ROOT/'build/p2-manual'
EXPORT_NAME = 'DenaliP2.efi'
CC = pci_identity.CC
# Preferred PE base, observed function entry RVAs, indirect sites, report-pointer table RVA.
PROFILES = {
    'denali': (0x140000000, 0x123c, (0x122c, 0x1360, 0x1574, 0x1694, 0x16fc, 0x1838, 0x1934), 0x2038),
    'tcg': (0x48200000, 0x11b4, (0x11a4, 0x12d8, 0x14ec, 0x160c, 0x1674, 0x17b0, 0x18ac), 0x2018),
}
MESSAGES = (b'P2 OBSERVED', b'P2 TABLE', b'P2 ENUMERATION', b'P2 HANDLE', b'P2 OPEN', b'P2 LOCATION', b'P2 CLOSE',
            b'P2 MISSING', b'P2 AMBIGUOUS', b'P2 CONFIG', b'P2 IDENTITY', b'P2 BUS', b'P2 BAR', b'P2 CHANGED')


def inspect(work, profile):
    base, core, targets, table = PROFILES[profile]
    path = work/(profile+'.efi')
    raw = path.read_bytes()
    report = probe.inspect(raw)
    pe, = struct.unpack_from('<I', raw, 60)
    opt = pe+24
    preferred, = struct.unpack_from('<Q', raw, opt+24)
    virtual, = struct.unpack_from('<I', raw, opt+56)
    require(report['bytes'] == 5120 and report['entry_rva'] == '0x1000' and preferred == base and virtual == 0x5000,
            'P2 PE base, entry or bounds')
    layout = (work/(profile+'.map')).read_text()
    for symbol, rva, obj in [('efi_main', 0x1000, profile), ('denali_pci_observe', core, 'identity'),
                             ('relocated', 0x3000, profile), ('enter', 0x2000, profile)]:
        require(re.findall(r'\s'+symbol+r'\s+([0-9a-fA-F]{16})\s+(\w+)\.obj', layout) == [(f'{base+rva:016x}', obj)],
                'P2 map symbol: '+symbol)
    by_rva = {}
    for i in range(4):
        name, _, addr, size, pos = struct.unpack_from('<8s4I', raw, opt+240+40*i)
        by_rva[name.rstrip(b'\0')] = (addr, raw[pos:pos+size])
    data_base, data = by_rva[b'.data']
    ro_base, ro = by_rva[b'.rdata']
    require(data_base == 0x3000 and data[:8] == struct.pack('<Q', base+0x2000) and
            ro_base == 0x2000 and ro.startswith(b'\r\nDENALI-P2 ENTER\r\n\0'), 'relocation to greeting')
    for index, message in enumerate(MESSAGES):
        addr, = struct.unpack_from('<Q', ro, table-ro_base+8*index)
        offset = addr-base-ro_base
        require(0 <= offset < len(ro) and ro[offset:].startswith(message+b'\r\n\0'), 'P2 fixed message table')
    items = probe.run(efi.LLVM/'llvm-readobj', '--coff-basereloc', path)
    fixups = [(kind, int(addr, 16)) for kind, addr in re.findall(r'Type: (\w+)\s+Address: (0x[0-9a-fA-F]+)', items)]
    require(fixups == [*(('DIR64', table+i*8) for i in range(len(MESSAGES))), ('DIR64', 0x3000), ('ABSOLUTE', 0x3000)],
            'unexpected P2 relocation')
    asm = probe.run(efi.LLVM/'llvm-objdump', '-d', '--no-show-raw-insn', path)
    calls = [(int(addr, 16)-base, int(reg)) for addr, reg in re.findall(r'^([a-f0-9]+):\s+blr\s+x(\d+)$', asm, re.MULTILINE)]
    require(calls == list(zip(targets, (10, 8, 8, 8, 8, 8, 8), strict=True)) and asm.count('\tblr') == 7 and
            re.findall(r'\bmrs\s+x\d+, (\w+)', asm) == ['CurrentEL', 'MIDR_EL1', 'CNTFRQ_EL0'] and
            not re.search(r'\b(?:br|msr|smc|svc|hvc|wfi|wfe|dc|ic|sys|tlbi)\s', asm), 'P2 unexpected branch or machine operation')
    require(len(re.findall(r'\bbl\s+'+f'{base+core:#x}'+r'\b', asm)) == 1, 'missing unique identity call')
    return {**report, 'mapped_bytes': virtual, 'dir64_relocations': len(MESSAGES)+1, 'indirect_sites': len(calls)}


def build(tmp):
    # The lock is the already accepted *unlinked* identity object audit, not an arbitrary .obj input.
    known = json.loads(pci_identity.EVIDENCE.read_text())
    require(sha(pci_identity.SOURCE) == known['project_inputs']['probe/pci_identity.c'] and
            sha(pci_identity.HEADER) == known['project_inputs']['probe/pci_identity.h'], 'PCI identity evidence mismatch')
    include = check('edk2')/'MdePkg/Include'
    headers = ['-isystem', include, '-isystem', include/'AArch64', '-fshort-wchar']
    env = {**os.environ, 'LC_ALL': 'C'}
    result = {}

    def run(cmd, cwd):
        return subprocess.check_output(cmd, cwd=cwd, env=env, stdin=subprocess.DEVNULL, text=True, timeout=25).strip()

    for profile, (base, *_rest) in PROFILES.items():
        macros = ['-DP2_TCG=1'] if profile == 'tcg' else []
        executable = tmp/('host-'+profile)
        run([CC, *host.CFLAGS, *headers, *macros, TEST, '-o', executable], tmp)
        require(run([executable], tmp) == 'PASS: P2 wrapper CPU, all result labels, console failure and no identifier disclosure',
                'P2 host wrapper')
        print(profile, 'mock platform, status labels and console failures passed', flush=True)
        previous = None
        for i in range(2):
            work = tmp/(profile+str(i))
            work.mkdir()
            for src, name, macros_for_obj in ((SOURCE, profile, macros), (pci_identity.SOURCE, 'identity', [])):
                run([CC, *probe.CROSS, *headers, *macros_for_obj, src, '-o', name+'.obj'], work)
            core = pci_identity.object_calls(work/'identity.obj')
            require(hashlib.sha256(core).hexdigest() == known['coff_sha256_without_timestamp'] and
                    run([efi.LLVM/'llvm-nm', '--undefined-only', work/(profile+'.obj')], work).split() ==
                    ['U', 'denali_pci_observe'], 'wrong core or wrapper imports')
            run([efi.LLD/'lld-link', *probe.LINK[:-3], f'/base:{base:#x}', '/map:'+profile+'.map', '/out:'+profile+'.efi',
                 profile+'.obj', 'identity.obj'], work)
            report = inspect(work, profile)
            candidate = (work/(profile+'.efi')).read_bytes()
            require(previous is None or previous == candidate and report == result[profile], 'P2 EFI rebuild mismatch')
            previous, result[profile] = candidate, report
    require(result['denali']['sha256'] != result['tcg']['sha256'], 'mixed P2 profiles')
    return {'inputs': {str(p.relative_to(ROOT)): sha(p) for p in (SOURCE, TEST, pci_identity.SOURCE, pci_identity.HEADER)},
            'identity_evidence_sha256': sha(pci_identity.EVIDENCE), 'images': result,
            'host_wrapper_sanitizers': ['address', 'undefined'], 'rebuilds_per_profile': 2, 'hardware': False, 'tcg': False,
            'scope': 'Linked PE/COFF and host mocks only; two isolated builds, neither booted or staged; no hardware qualification.'}


def export_manual(tmp, data):
    require(EVIDENCE.read_bytes() == data, 'P2 manual export requires the exact accepted build report')
    profiles = json.loads(data)['images']
    denali, tcg = (profiles[k] for k in ('denali', 'tcg'))
    image = (tmp/'denali0/denali.efi').read_bytes()
    digest = hashlib.sha256(image).hexdigest()
    require(denali['bytes'] == len(image) == 5120 and digest == denali['sha256'] != tcg['sha256'] and
            (tmp/'denali1/denali.efi').read_bytes() == image, 'manual payload is not the twice-rebuilt Denali PE')
    require(EXPORT.resolve() == EXPORT, 'manual export must stay in the local build tree')
    EXPORT.mkdir(mode=0o700)  # no replacement or reuse; no disk or firmware target argument
    path = EXPORT/EXPORT_NAME
    with path.open('xb') as file:
        os.fchmod(file.fileno(), 0o400)
        file.write(image)
        file.flush()
        os.fsync(file.fileno())
    require(sha(path) == digest, 'manual export read-back differs')
    return path


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    action = parser.add_mutually_exclusive_group()
    action.add_argument('--record', action='store_true')
    action.add_argument('--export-denali-manual', action='store_true')
    args = parser.parse_args()
    require(os.geteuid() != 0 and EVIDENCE.resolve() == EVIDENCE and
            not (args.record and os.path.lexists(EVIDENCE)) and
            not (args.export_denali_manual and os.path.lexists(EXPORT)), 'non-root and exclusive output only')
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix='denali-p2-build-') as path:
        tmp = Path(path).resolve()
        report = build(tmp)
        data = (json.dumps(report, indent=2, sort_keys=True)+'\n').encode()
        if args.record:
            with EVIDENCE.open('xb') as file:
                file.write(data)
                file.flush()
                os.fsync(file.fileno())
        require(EVIDENCE.read_bytes() == data, 'P2 build evidence drift')
        if args.export_denali_manual:
            print('Exported non-fallback Denali probe:', export_manual(tmp, data))
    print('PASS: two repeatable ARM64 EFI binaries and mock wrapper tests; neither EFI was executed')


if __name__ == '__main__':
    main()
