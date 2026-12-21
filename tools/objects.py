"""A2 compile-only experiment. No IOKit, SDK substitution, prelink or installable drivers."""
import argparse
import importlib.util
import json
import os
import subprocess
import tempfile
from pathlib import Path
from unittest.mock import patch

from host import UNITS
from r0 import CORE, OS, SP, require, sha, toml
from sources import ROOT, check


def load_target():
    profile = toml(CORE / 'profiles/os' / OS / 'profile.toml')['os']
    spec = importlib.util.spec_from_file_location('kernel_target', CORE / 'scripts/kernel_target.py')
    target = importlib.util.module_from_spec(spec)
    with patch.dict(os.environ, UNIXNU_XNU_ARCH=profile['arch'], UNIXNU_IOS_VERSION=profile['ios_version']):
        spec.loader.exec_module(target)
    return target


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--record', action='store_true')
    options = parser.parse_args()
    for name in ('sp11', 'core'):
        check(name)
    target = load_target()
    # Use the compiler itself, not the xcrun shim that injects a macOS sysroot.
    cc = os.environ.get('CC') or subprocess.check_output(['xcrun', '--find', 'clang'], text=True).strip()
    flags = ['-target', target.TRIPLE, '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-ffreestanding',
             '-nostdlibinc', '-fno-builtin', '-mgeneral-regs-only', '-I', str(SP / 'include')]
    outputs = {}
    with tempfile.TemporaryDirectory() as tmp:
        for group in ('stage2', 'stage3'):
            for unit in UNITS[group]:
                path = SP / 'drivers' / (unit + '.c')
                hashes = []
                for i in range(2):
                    obj = Path(tmp) / f'{path.stem}-{i}.o'
                    subprocess.run([cc, *flags, '-c', path, '-o', obj], cwd=tmp, check=True, timeout=30,
                                   env={'PATH': '/usr/bin:/bin', 'TMPDIR': tmp, 'LC_ALL': 'C'})
                    target.check_object(obj.read_bytes(), path.name)
                    hashes.append(sha(obj))
                require(hashes[0] == hashes[1], unit)
                outputs[unit] = hashes[0]
    result = {'target': target.TRIPLE, 'objects': outputs,
              'compiler': subprocess.check_output([cc, '--version'], text=True).splitlines()[0]}
    evidence = ROOT / 'evidence/objects.json'
    text = json.dumps(result, indent=2, sort_keys=True) + '\n'
    if options.record:
        evidence.write_text(text)
    require(evidence.read_text() == text, 'compiler or object drift; compare locally before re-recording')
    print(f'PASS: {len(outputs)} repeatable {target.TRIPLE} freestanding objects, no kernel archive or link')


if __name__ == '__main__':
    main()
