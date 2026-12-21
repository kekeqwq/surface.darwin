"""Build the strict final-map helper for host sanitizers and freestanding ARM64 COFF."""
import hashlib
import os
import re
import struct
import subprocess
import tempfile
from pathlib import Path

import efi
from host import CFLAGS
from r0 import require
from sources import ROOT, check

import probe

SOURCE = ROOT/'probe/denali_window.c'
TEST = ROOT/'tests/denali_window.c'
ABI = ROOT/'probe/denali_boot_window.c'
ABI_TEST = ROOT/'tests/denali_boot_window.c'


def coff(work, source, flags, export, imports):
    previous = None
    for i in range(2):
        obj = work/(source.stem+f'-{i}.obj')
        subprocess.run([probe.CC, *probe.CROSS, *flags, source, '-o', obj], cwd=work, check=True, timeout=15)
        data = obj.read_bytes()
        defined = probe.run(efi.LLVM/'llvm-nm', '--defined-only', '--extern-only', obj).split()
        names = [defined[i] for i in range(2, len(defined), 3)]
        require(struct.unpack_from('<H', data)[0] == 0xaa64 and
                names in ([export], [export, 'denali_publish_stage'], ['denali_publish_stage', export]) and
                probe.run(efi.LLVM/'llvm-nm', '--undefined-only', obj).split() in (imports, imports + ['U', 'denali_publish_stage'], ['U', 'denali_publish_stage'] + imports),
                'wrong architecture, exports or imports')
        asm = probe.run(efi.LLVM/'llvm-objdump', '-d', '--no-show-raw-insn', obj)
        ops = re.findall(r'^\s*[a-f0-9]+:\s+([a-z0-9.]+)\b', asm, re.MULTILINE)
        is_gate = source == ROOT/'probe/denali_marker_gate.c'
        require(ops.count('blr') == (2 if is_gate else 0) and 'ret' in ops and
                not set(ops) & {'br', 'mrs', 'msr', 'hvc', 'smc', 'svc', 'wfi', 'wfe'},
                'missing disassembly or unexpected indirect branch or privileged operation')
        normalized = data[:4]+bytes(4)+data[8:]
        require(previous is None or normalized == previous, 'non-reproducible Denali helper COFF')
        previous = normalized
    return hashlib.sha256(previous).hexdigest()


def main():
    require(os.geteuid() != 0, 'run Denali memory helper build as non-root')
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix='denali-window-object-') as raw:
        work = Path(raw).resolve()
        host = work/'host'
        subprocess.run([probe.CC, *CFLAGS, SOURCE, TEST, '-o', host], cwd=work, check=True, timeout=15)
        require(probe.run(host) == 'PASS: strict Denali map exclusions, keep-outs, invalid intervals and slot exhaustion',
                'Denali map sanitizer control output')
        projection = coff(work, SOURCE, [], 'denali_window_project', [])
        mu = check('edk2')/'MdePkg/Include'
        db = check('DarwinBoot')/'DarwinBootPkg/Driver'
        include = ['-fshort-wchar', '-isystem', mu, '-isystem', mu/'AArch64', '-isystem', db]
        gate_src = ROOT/'probe/denali_marker_gate.c'
        gate_host = work/'marker-gate-host'
        dispatch = ROOT/'probe/denali_marker_dispatch.c'
        for variant in ([], ['-DDENALI_FIRST_CPU_ONLY'], ['-DDENALI_FIRST_CPU_ONLY', '-DDENALI_C_ENTRY_ONLY']):
            subprocess.run([probe.CC, *CFLAGS, *include, '-I', ROOT/'probe', '-DMARKER_DISPATCH_HOST_TEST',
                            *variant, gate_src, dispatch, ROOT/'tests/denali_marker_gate.c',
                            '-o', gate_host], cwd=work, check=True, timeout=15)
            require(probe.run(gate_host) == '', 'terminal gate mock failure')
        gate = coff(work, gate_src, include, 'denali_marker_gate', [])
        terminal = work/'dispatch.obj'
        subprocess.run([probe.CC, *probe.CROSS, *include, dispatch, '-o', terminal], check=True, timeout=15)
        require(probe.run(efi.LLVM/'llvm-nm', '--undefined-only', terminal).split() ==
                ['U', 'DarwinEnter', 'U', 'denali_marker_gate'], 'unexpected dispatch dependency')
        text = probe.run(efi.LLVM/'llvm-objdump', '-d', '--no-show-raw-insn', terminal)
        ops = re.findall(r'^\s*[a-f0-9]+:\s+([a-z0-9.]+)\b', text, re.MULTILINE)
        require(ops.count('bl') == 2 and ops.count('ret') == 1 and not {'br', 'blr'} & set(ops) and
                'msr wfe b' in ' '.join(ops), 'unexpected terminal path')
        print('PASS: synthetic marker final-map and exit retry mocks; ARM64 COFF:', gate)
        attrs_host = work/'attrs-host'
        subprocess.run([probe.CC, *CFLAGS, *include, ROOT/'tests/denali_head_attrs.c', '-o', attrs_host],
                       cwd=work, check=True, timeout=15)
        require(probe.run(attrs_host) == '', 'Denali head attribute controls')
        abi_host = work/'abi-host'
        subprocess.run([probe.CC, *CFLAGS, *include, SOURCE, ABI, ABI_TEST, '-o', abi_host], cwd=work, check=True, timeout=15)
        require(probe.run(abi_host) == 'PASS: Denali boot_args and unaligned ADT exclusions publish only on validated handoff',
                'Denali ABI sanitizer control output')
        publisher = coff(work, ABI, include, 'denali_boot_window_publish', ['U', 'denali_window_project'])
    print('PASS: Denali window ASan/UBSan controls; standalone ARM64 COFF:', projection)
    print('PASS: DarwinBoot ABI ASan/UBSan controls; standalone ARM64 COFF:', publisher)


if __name__ == '__main__':
    main()
