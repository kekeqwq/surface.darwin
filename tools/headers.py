"""A2: prepare a disposable XNU checkout; optionally run only the macOS installhdrs pass."""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from r0 import CACHE, CORE, context, overlay, require, sha
from sources import OPTIONAL, ROOT, check, git

TRUST = 'EXTERNAL_HEADERS/TrustCache'
DRIVER = 'iokit/DriverKit'


def header_cache(tree, env):
    # Same directory caches as prepare-xnu-source.py. Only pinned local Git blobs, never API or archive fallbacks.
    dest = tree / '.cache/sources'
    dest.mkdir()
    driver = env['UNIXNU_DRIVERKIT_TAG'].removeprefix('xnu-')
    trust = env['UNIXNU_TRUSTCACHE_TAG'].removeprefix('xnu-')
    require(driver == env['UNIXNU_XNU_VERSION'] == '12377.121.6' and trust == '8796.101.5', 'header revisions')
    for repo, folder, key in [('xnu', DRIVER, f'driverkit-{driver}'),
                              ('xnu', DRIVER + '/crypto', f'driverkit-crypto-{driver}'),
                              ('trust_headers', TRUST, f'trustcache-{trust}')]:
        entries = []
        for line in git(CACHE / repo, 'ls-tree', 'HEAD:' + folder).splitlines():
            if not line.endswith('.h'):
                continue
            mode, kind, blob, name = line.split(maxsplit=3)
            path = CACHE / repo / folder / name
            require(mode == '100644' and kind == 'blob' and not path.is_symlink(), path)
            entries.append({'type': 'file', 'name': name, 'sha': blob, 'download_url': path.as_uri()})
        require(entries, key)
        (dest / f'xnu-{key}.json').write_text(json.dumps(entries))
        print(f'local headers: {repo}/{folder}: {len(entries)}')


def prepare(ctx):
    from unixnu import kernel, patches, tree
    overlay(ctx)
    tree.assemble(ctx, ctx.modules)
    kernel.preflight(ctx)
    env = dict(os.environ, **kernel.version_env(ctx.modules, ctx))
    for name in ('xnu', 'AvailabilityVersions', 'libplatform', 'libdispatch'):
        require((ctx.tree / 'refer' / name).resolve() == CACHE / name, name)
    header_cache(ctx.tree, env)
    plan = patches.prepare(ctx, ctx.modules, env=env)
    work = ctx.tree / '.cache/xnu-work'
    restored = json.loads((ctx.tree / '.cache/sources/xnu-restored-headers.json').read_text())
    expected = {p.name: sha(p) for p in (CACHE / 'trust_headers' / TRUST).glob('*.h')}
    require(len(restored) == len(expected) == 5, 'unexpected restored header count')
    require({row['name']: row['sha256'] for row in restored} == expected, 'restored headers differ')
    for name, digest in expected.items():
        require(sha(work / TRUST / name) == digest, name)
    # Compare the real checkout, including new patch files, against A1's independently composed index.
    git(work, 'add', '-f', '-A', '--', '.', ':(exclude)' + TRUST)
    actual = git(work, 'write-tree')
    audit = json.loads((ROOT / 'evidence/r0.json').read_text())['patches']
    require(len(plan.read_text().splitlines()) == audit['overlay_patch_count'] == 145, 'plan count')
    require(actual == audit['xnu_after_index_only'], f'checkout differs: {actual}')
    git(work, 'add', '-f', '--', TRUST)
    print('PASS: patches.prepare: 145 patches, tree', actual)
    print('PASS: 5 verified Apple headers, tree', git(work, 'write-tree'))
    return dict(env, UNIXNU_PATCH_LIST=str(plan), XNU_BOOTSTRAP='1', XNU_BOOT_PROGRESS='0', JOBS='4', ZERO_AR_DATE='1')


def generator(ctx, env, include):
    """Experimental macOS host tools only. No changes to Xcode, CLT or PATH."""
    repo = check('iig-port')
    pin = OPTIONAL['iig-port'][1]
    require(f"IIG_PORT_COMMIT = '{pin}'" in (CORE / 'scripts/linux/setup-toolchain.py').read_text(), 'iig-port pin')
    source = repo / 'iig.cpp'
    require((include / 'clang-c/Index.h').is_file(), 'pass the LLVM 21 include directory containing clang-c/Index.h')
    clang = Path(subprocess.check_output(['/usr/bin/xcrun', '--find', 'clang++'], text=True).strip())
    lib = clang.parent.parent / 'lib'
    migcom = lib.parent / 'libexec/migcom'
    require(os.access(migcom, os.X_OK), migcom)
    iig = ctx.work / 'iig'
    subprocess.run(['/usr/bin/xcrun', '--sdk', 'macosx', 'clang++', '-std=c++17',
                    '-isystem', include, source, lib / 'libclang.dylib',
                    f'-Wl,-rpath,{lib}', '-o', iig], check=True, timeout=60)
    version = subprocess.check_output([iig, '--version'], text=True).strip()
    require(version == 'DriverKit-440', version)
    print('candidate: Nyktis/iig-port', pin, version, 'source SHA-256', sha(source))
    print('candidate: MIGCOM', migcom, 'SHA-256', sha(migcom))
    env.update(IIG=str(iig), MIGCOM=str(migcom))


def install(ctx, env):
    # Deliberate stop before firehose/xcodebuild. No substituted SDK, no kernel link, no archive builders.
    script = ctx.tree / 'scripts/build-xnu-4k-baseline.sh'
    require(sha(script) == sha(CORE / 'scripts' / script.name), 'baseline script')
    stop = 'if [ ! -f "$KERNEL_SDKROOT/usr/local/lib/kernel/libfirehose_kernel.a" ]; then'
    text = script.read_text()
    require(text.count(stop) == 1, 'baseline split point')
    prefix = text.split(stop)[0]
    require('make -C .cache/xnu-work installhdrs SDKROOT=macosx' in prefix, 'header recipe')
    header_pass = script.with_name('denali-installhdrs.sh')
    header_pass.write_text(prefix)
    for name in ('cmake', 'ninja', 'make', 'unifdef'):
        require(shutil.which(name), f'{name} missing from PATH')
    print('macOS installhdrs only: prefix SHA-256', sha(header_pass), flush=True)
    status = subprocess.run(['/bin/bash', header_pass], cwd=ctx.tree, env=env, timeout=240, check=False)
    fake = ctx.tree / '.cache/fakeroot'
    framework = fake / 'System/Library/Frameworks/Kernel.framework/Versions/A'
    clock = sorted(p for p in framework.glob('*/kern/clock.h') if p.is_file())
    for path in [fake / 'usr/local/libexec/availability.pl', *clock]:
        if path.is_file():
            print(path.relative_to(fake), sha(path))
    if status.returncode:
        raise SystemExit(f'FAIL: installhdrs returned {status.returncode}; no kernel build attempted')
    require(clock and (fake / '.xnu-12377.121.6-headers').is_file(), 'missing installed XNU headers')
    exported = ctx.tree / 'build/xnu/obj/EXPORT_HDRS/iokit/DriverKit'
    interfaces = sorted((ctx.tree / '.cache/xnu-work' / DRIVER).glob('*.iig'))
    require(interfaces, 'no .iig inputs')
    for interface in interfaces:
        hdr = exported / (interface.stem + '.h')
        require(hdr.is_file() and hdr.stat().st_size, hdr)
        print('export', hdr.name, sha(hdr))
    print('PASS: macOS XNU installhdrs only; no iOS compile records or kernel')


def isolate(tmp):
    env = {'PATH': os.environ['PATH'], 'HOME': str(tmp), 'TMPDIR': str(tmp), 'LC_ALL': 'C',
           'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': os.devnull, 'GIT_ALLOW_PROTOCOL': 'file',
           'GIT_TERMINAL_PROMPT': '0', 'PYTHONDONTWRITEBYTECODE': '1'}
    if 'DEVELOPER_DIR' in os.environ:
        env['DEVELOPER_DIR'] = os.environ['DEVELOPER_DIR']
    os.environ.clear()
    os.environ.update(env)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--install', action='store_true', help='also run the macOS installhdrs recipe')
    parser.add_argument('--iig-port', type=Path, metavar='LLVM_INCLUDE',
                        help='experimental installhdrs using iig-port, Apple libclang and explicit CLT migcom')
    parser.add_argument('--objects', action='store_true', help='compile isolated kernel-facing objects after installhdrs')
    args = parser.parse_args()
    if args.objects and not (args.install or args.iig_port):
        parser.error('--objects requires --install or --iig-port')
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir).resolve()
        isolate(tmp)
        ctx = context(tmp)
        env = prepare(ctx)
        if args.install or args.iig_port:
            require(sys.platform == 'darwin', 'macOS only')
            if args.iig_port:
                generator(ctx, env, args.iig_port.resolve())
            install(ctx, env)
            if args.objects:
                import kobjects
                kobjects.build(ctx)
    for name in ('xnu', 'AvailabilityVersions', 'libplatform', 'libdispatch', 'trust_headers', 'ArmCpu', 'ArmDTPlatform'):
        check(name)


if __name__ == '__main__':
    main()
