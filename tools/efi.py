"""Build standalone AArch64 UEFI modules, never Surface firmware. No disk or NVRAM deployment."""
import argparse
import hashlib
import os
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

from headers import isolate
from r0 import require
from sources import MU, ROOT, check, git

# Paths from core/package/build.sh, not recursive submodule updates.
LINKS = {'brotli': 'BaseTools/Source/C/BrotliCompress/brotli',
         'libfdt': 'MdePkg/Library/BaseFdtLib/libfdt', 'mipisyst': 'MdePkg/Library/MipiSysTLib/mipisyst'}
_PINNED_LLVM = Path('/nix/store/gwvf55kk8fbi2v2illf1pjx9az7wni63-llvm-21.1.8/bin')
LLVM = _PINNED_LLVM if (_PINNED_LLVM/'llvm-readobj').exists() else \
    Path(shutil.which('llvm-readobj')).parent
CLANG = Path('/nix/store/p68gp7kgr2md75cpkqkp38dw9y4ds8mn-clang-21.1.8/bin')
LLD = Path('/nix/store/ryhbfbbxv499af7pwbn5r9jav9vhgp5x-lld-21.1.8/bin')


def assemble(tmp, tools):
    mu = check('edk2')
    core = check('core')
    src = check('DarwinBoot')
    dest = tmp / 'mu'
    ignore = shutil.ignore_patterns('.git')
    shutil.copytree(mu, dest, symlinks=True, ignore=ignore)
    for name, rel in LINKS.items():
        require(git(mu, 'rev-parse', 'HEAD:' + rel) == MU[name][1], name)
        (dest / rel).rmdir()
        shutil.copytree(check(name), dest / rel, symlinks=True, ignore=ignore)
        print('Mu gitlink', rel, MU[name][1])
    tree = tmp / 'tree'
    shutil.copytree(core / 'package', tree / 'package', symlinks=True)
    shutil.copytree(src, tree / 'drivers/DarwinBoot', symlinks=True, ignore=ignore)
    (tree / 'scripts').mkdir()
    shutil.copyfile(core / 'scripts/build-darwinboot.sh', tree / 'scripts/build-darwinboot.sh')
    bindir = tmp / 'toolchain'
    bindir.mkdir()
    for tool, prefix in {'clang': CLANG, 'llvm-rc': LLVM, 'llvm-lib': LLVM, 'lld-link': LLD}.items():
        path = (tools or prefix) / tool
        require(path.is_file() and os.access(path, os.X_OK), path)
        (bindir / tool).symlink_to(path)
    env = dict(os.environ, UNIXNU_EDK2=str(dest), CLANG_BIN=str(bindir) + '/', PYTHON_COMMAND='python3',
               JOBS='6', TARGET='RELEASE', SOURCE_DATE_EPOCH='1704067200')
    return tree, env


def modules(tree, env):
    # BaseTools is a host build. Avoid accidentally selecting a Nix gcc via `cc` on macOS.
    base = Path(env['UNIXNU_EDK2']) / 'BaseTools/Source/C'
    subprocess.run(['make', '-C', base, '-j' + env['JOBS'], 'CC=/usr/bin/clang', 'CXX=/usr/bin/clang++',
                    'AR=/usr/bin/ar'], env=env, check=True, timeout=300)
    for args in (['package/build.sh', '-b', 'RELEASE'], ['scripts/build-darwinboot.sh']):
        subprocess.run(['/bin/bash', *args], env=env, cwd=tree, timeout=600, check=True)
    driver = tree / 'build/DarwinBoot/RELEASE_CLANGPDB/AARCH64'
    return {'UniXNU': tree / 'package/Build/Out/AARCH64-RELEASE/UniXNU.efi',
            'DarwinBoot': driver / 'DarwinBoot.efi', 'DarwinBootValidation': driver / 'DarwinBootValidation.efi'}


def inspect(data, name, subsystem):
    pe = struct.unpack_from('<I', data, 60)[0]
    require(data[:2] == b'MZ' and data[pe:pe + 4] == b'PE\0\0', 'PE signature')
    cpu, count, stamp, _, _, size, flags = struct.unpack_from('<HHIIIHH', data, pe + 4)
    opt = pe + 24
    require(cpu == 0xaa64 and flags & 2 and not flags & 1, 'ARM64 COFF')
    require(size >= 240 and struct.unpack_from('<H', data, opt)[0] == 0x20b, 'PE32+')
    require(struct.unpack_from('<H', data, opt + 68)[0] == subsystem, 'wrong EFI subsystem')
    entry = struct.unpack_from('<I', data, opt + 16)[0]
    for idx in (1, 9, 12, 13):
        require(not struct.unpack_from('<Q', data, opt + 112 + 8 * idx)[0], 'runtime imports or TLS')
    reloc, length = struct.unpack_from('<II', data, opt + 152)
    code = fixups = False
    for i in range(count):
        pos = opt + size + 40 * i
        label, n, rva, raw, ptr = struct.unpack_from('<8sIIII', data, pos)
        kind = struct.unpack_from('<I', data, pos + 36)[0]
        require(ptr + raw <= len(data) and kind & 0xa0000000 != 0xa0000000, label)
        if rva <= entry < rva + min(n, raw) and kind & 0x20000000:
            code = True
        if rva == reloc and 10 <= length <= min(n, raw):
            fixups = True
    require(code and fixups, 'entry/relocation')
    print('module', name, 'ARM64', subsystem, 'entry', hex(entry), 'stamp', stamp, 'bytes', len(data),
          hashlib.sha256(data).hexdigest())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--keep', action='store_true', help='retain temporary workspace')
    parser.add_argument('--tools', type=Path, help='alternate LLVM bin directory including lld-link')
    args = parser.parse_args()
    tmp = Path(tempfile.mkdtemp(prefix='denali-efi-', dir='/private/tmp'))
    print('workspace', tmp, flush=True)
    try:
        isolate(tmp)
        tree, env = assemble(tmp, args.tools.resolve() if args.tools else None)
        apps = modules(tree, env)
        for name, path in apps.items():
            inspect(path.read_bytes(), name, 10 if name == 'UniXNU' else 11)
        dest = ROOT / 'build/efi-reference'
        require(dest.resolve() == dest, 'redirected output')
        dest.mkdir(parents=True, exist_ok=True)
        for path in apps.values():
            require(not (dest / path.name).is_symlink(), path.name)
            shutil.copyfile(path, dest / path.name)
        print('PASS: reference modules only; not a probe or an ESP')
    finally:
        if not args.keep:
            shutil.rmtree(tmp)
        for name in ('edk2', 'core', 'DarwinBoot', *LINKS):
            check(name)


if __name__ == '__main__':
    main()
