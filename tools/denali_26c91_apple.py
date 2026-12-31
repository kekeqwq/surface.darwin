"""Create one new 26C91 disk image via Apple's installer. Never start the installed OS."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import plistlib
import shutil
import stat
import subprocess
import tempfile
import time

from denali_26c91_ipsw import WORK, DISK, DIGEST, BUILD, VERSION, check, private, sha
from r0 import require
from sources import ROOT

SOURCE = ROOT/'tools/denali_26c91_apple.m'
ENTITLEMENTS = SOURCE.with_suffix('.entitlements')
CAPACITY = 100_000_000_000
GIB = 1 << 30
COMPLETED = b'VZMacOSInstaller 27.3.1 26C91\n'


def private_folder(directory):
    info = directory.lstat()
    require(directory.resolve(strict=True) == directory and stat.S_ISDIR(info.st_mode)
            and info.st_uid == os.getuid() and not info.st_mode & 0o077,
            'expected a private installation directory')


def new_record(path, data):
    with path.open('x') as f:
        json.dump(data, f, indent=2, sort_keys=True)
        f.write('\n')
        f.flush()
        os.fsync(f.fileno())


def compiler(directory):
    private_folder(directory)
    executable = directory/'AppleRestore'
    require(not os.path.lexists(executable), 'new build directory required')
    expected = {'com.apple.security.virtualization': True}
    require(plistlib.loads(ENTITLEMENTS.read_bytes()) == expected, 'unexpected entitlement')
    inputs = {p.name: sha(p) for p in (SOURCE, ENTITLEMENTS)}
    subprocess.run(['/usr/bin/xcrun', '--sdk', 'macosx', 'clang', '-arch', 'arm64',
                    '-mmacosx-version-min=14', '-fobjc-arc', '-fblocks',
                    '-Wall', '-Wextra', '-Werror', '-O2', '-framework', 'Foundation',
                    '-framework', 'Virtualization', '-o', executable, SOURCE], check=True)
    sign = '/usr/bin/codesign'
    subprocess.run([sign, '--force', '--sign', '-', '--identifier', 'local.denali.macrestore',
                    '--entitlements', ENTITLEMENTS, executable], check=True)
    subprocess.run([sign, '--verify', '--strict', executable], check=True)
    actual = subprocess.check_output([sign, '-d', '--entitlements', '-', '--xml', executable],
                                     stderr=subprocess.PIPE)
    require(plistlib.loads(actual) == expected and inputs == {p.name: sha(p) for p in (SOURCE, ENTITLEMENTS)}
            and private(executable).st_mode & stat.S_IXUSR, 'installer changed')
    return executable, inputs | {executable.name: sha(executable)}


def completed(directory):
    private_folder(directory)
    result = directory/'apple.completed'
    image = directory/'disk.img'
    require(private(result).st_size == len(COMPLETED) and result.read_bytes() == COMPLETED,
            'no successful Apple completion')
    st = private(image)
    require(st.st_size == CAPACITY and 0 < st.st_blocks * 512 <= CAPACITY + 4096,
            'unexpected installation image')
    for name in ('identifier.bin', 'hardware.bin', 'aux.bin'):
        require(private(directory/name).st_size > 0, 'incomplete Apple metadata')
    return image


def install(executable, inputs):
    # No general disk path, previous virtual machine, attached device, or arbitrary URL.
    before = private(DISK)
    require(not before.st_mode & 0o222, 'IPSW must be read-only')
    print('Checking the complete restore archive and Apple manifest', flush=True)
    check()
    current = private(DISK)
    require(os.path.samestat(before, current) and before.st_mtime_ns == current.st_mtime_ns
            and before.st_mode == current.st_mode, 'archive changed')
    available = shutil.disk_usage(WORK).free
    print(f'Available before Apple installation: {available/GIB:.2f} GiB', flush=True)
    # Report actual space and let Apple's installer handle storage errors.
    require(sha(executable) == inputs[executable.name], 'recompile installer')
    directory = Path(tempfile.mkdtemp(dir=WORK, prefix='apple-'))
    private_folder(directory)
    print('New private Apple installation', directory.name, flush=True)
    t0 = time.monotonic()
    subprocess.run([executable, DISK], check=True, cwd=directory)
    image = completed(directory)
    report = {'framework': 'Virtualization.framework', 'installer': 'VZMacOSInstaller',
              'build': BUILD, 'version': VERSION, 'ipsw_sha256': DIGEST,
              'inputs_sha256': inputs, 'elapsed_seconds': round(time.monotonic()-t0),
              'logical_bytes': image.stat().st_size, 'allocated_bytes': image.stat().st_blocks*512,
              'post_install_boot_requested': False, 'physical_target_attached': False}
    new_record(directory/'installation.json', report)
    print('Installation finished, private image ready for volume inventory', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    actions = parser.add_mutually_exclusive_group(required=True)
    actions.add_argument('--compile', action='store_true')
    actions.add_argument('--install', action='store_true')
    args = parser.parse_args()
    require(os.geteuid() != 0 and os.uname().sysname == 'Darwin' and os.uname().machine == 'arm64',
            'run as the owner on Apple silicon')
    os.umask(0o077)
    WORK.mkdir(parents=True, exist_ok=True)
    private_folder(WORK)
    with (WORK/'apple.lock').open('a') as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        build = Path(tempfile.mkdtemp(dir=WORK, prefix='compiler-'))
        exe, inputs = compiler(build)
        print('Compiled and verified', inputs, flush=True)
        if args.install:
            with (WORK/'download.lock').open('a') as source_lock:
                fcntl.flock(source_lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                install(exe, inputs)


if __name__ == '__main__':
    main()
