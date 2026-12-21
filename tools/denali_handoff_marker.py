"""Build an unbundled Denali post-handoff OLED marker; never writes media or boots it."""
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile

import denali_shadow_stage as stage
import efi
from r0 import require
from sources import ROOT


def wrap(code):
    require(type(code) is bytes and 0 < len(code) <= 4096-stage.ENTRY_OFFSET and len(code) % 4 == 0 and
            any(code[:4]), 'unexpected marker code size or entry')
    blank = stage.inert_macho()
    return blank[:stage.ENTRY_OFFSET]+code.ljust(4096-stage.ENTRY_OFFSET, b'\0')


def assemble(work):
    obj, blob = work/'marker.o', work/'marker.text'
    subprocess.run([efi.CLANG/'clang', '--target=aarch64-none-elf', '-c', ROOT/'probe/denali_handoff_marker.S',
                    '-o', obj], check=True, timeout=20)
    relocs = subprocess.check_output([efi.LLVM/'llvm-readobj', '--relocations', obj], text=True, timeout=10)
    require(re.search(r'Relocations \[\s*\]', relocs) is not None, 'marker must be position independent')
    asm = subprocess.check_output([efi.LLVM/'llvm-objdump', '-d', '--no-show-raw-insn', obj], text=True, timeout=10)
    ops = re.findall(r'^\s*[0-9a-f]+:\s+([a-z]+)\b([^\n]*)', asm, re.M)
    require([op for op, _ in ops if op.startswith('st')] == ['str'] and
            not any(op in ('bl', 'blr', 'br', 'ret', 'svc', 'smc', 'hvc', 'msr') for op, _ in ops) and
            [arg.strip() for op, arg in ops if op == 'mrs'] == ['x9, CurrentEL', 'x9, SCTLR_EL1'] and
            any(op == 'wfe' for op, _ in ops), 'unexpected marker side effect, call or entry guard')
    subprocess.run([efi.LLVM/'llvm-objcopy', '-O', 'binary', '--only-section=.text', obj, blob], check=True, timeout=10)
    return wrap(blob.read_bytes())


def main():
    require(os.geteuid() != 0, 'non-root local build only')
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as other:
        work = Path(tempfile.mkdtemp(prefix='denali-handoff-marker-', dir=ROOT/'build'))
        payload = assemble(work)
        require(assemble(Path(other)) == payload, 'marker rebuild differs')
        out = work/'marker.macho'
        with out.open('xb') as f:
            f.write(payload)
            os.fchmod(f.fileno(), 0o400)
        print(f'{hashlib.sha256(payload).hexdigest()}  {out}')
    print('Unbundled synthetic marker only; no EFI driver, boot media or firmware execution')


if __name__ == '__main__':
    main()
