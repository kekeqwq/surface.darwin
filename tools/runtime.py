"""Compile-only SP11 storage experiment, with a separate host signature check. Never boot this archive."""
import argparse
import ctypes
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

import bootstrap
import storage
from objects import load_target
from r0 import CACHE, CORE, OS, SP, require, sha, toml
from sources import PINS, ROOT, check

from probe import run

WINDOWS = ('OS', 'SystemOS', 'App')
POLICIES = storage.REFERENCE / 'scripts/policies' / OS
PROFILE = CORE / 'profiles/os' / OS / 'profile.toml'
INPUTS = ('core', 'sp11', 'sheng', 'ShengUfs', 'RamBlock', 'VirtioMmioBlock', 'VerifiedRoot', 'IOStorageFamily')
DRIVERS = ('ShengUfs', 'RamBlock', 'VirtioMmioBlock')
UNITS = ('IOBlockStorageDevice', 'NativeUfs', 'NativeRamBlock', 'SourceStorage', 'SourceRootPolicies',
         'SourceRootBinding', 'SP11NvmeRootTransport', 'verified_root', 'xnu_crypto', 'RootAnchor')


def openssl_env(tmp):
    """Normalize either a standard or a split Nix OpenSSL 3 installation for the unmodified tests."""
    cli = Path(shutil.which('openssl') or 'missing').resolve(strict=True)
    version = run(cli, 'version')
    require(version.startswith('OpenSSL 3.'), 'select OpenSSL 3 on the child PATH')
    libs = re.findall(r'^\s+(/\S+/lib/libcrypto\.3\.dylib) ', run('otool', '-L', cli), re.MULTILINE)
    require(len(libs) == 1, 'expected one OpenSSL 3 runtime')
    lib = Path(libs[0]).resolve(strict=True).parent
    include = lib.parent / 'include'
    if not (include / 'openssl/evp.h').is_file():
        candidates = [p for p in Path('/nix/store').glob('*-openssl-*-dev/lib/pkgconfig/libcrypto.pc')
                      if 'prefix=' + str(lib.parent) in p.read_text().splitlines()]
        require(len(candidates) == 1, 'no matching OpenSSL development output')
        include = candidates[0].parents[2] / 'include'
    require((include / 'openssl/evp.h').is_file(), 'OpenSSL 3 headers')
    prefix = tmp / 'openssl'
    prefix.mkdir()
    (prefix / 'lib').symlink_to(lib)
    (prefix / 'include').symlink_to(include)
    return prefix, version


def host_provider(tmp):
    prefix, version = openssl_env(tmp)
    host = tmp / 'host'
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1')
    env.pop('PYTHONOPTIMIZE', None)
    subprocess.run([sys.executable, '-B', check('VerifiedRoot') / 'tests/check.py', '--output', host,
                    '--openssl-prefix', prefix], check=True, timeout=100, env=env)
    checks = json.loads((host / 'checks.json').read_text())
    require(checks['real_c_parser'] and checks['real_openssl_signature_verification'] and
            checks['native_arm64_ios17_cross_compile'] and len(checks['checks']) == 9, 'VerifiedRoot host tests')
    return ctypes.CDLL(str(host / 'verified-root.dylib')), {'openssl': version, 'host_groups': len(checks['checks'])}


def reference_headers(lib):
    """Check authenticity relative to the *reference* public anchor, not an installation key or the images."""
    sys.path.insert(0, str(CORE / 'scripts'))
    from unixnu import root_policies
    root = toml(PROFILE)['root']
    verify = lib.vr_host_open_header
    verify.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_uint64,
                       ctypes.POINTER(root_policies.View)]
    verify.restype = ctypes.c_int
    reports, anchors = {}, set()
    for name in WINDOWS:
        folder = POLICIES / name
        digest = root[name.lower() + '_image_sha256']
        identity = uuid.UUID(root[name.lower() + '_volume_uuid'])
        item = root_policies.validate(folder, digest, str(identity))
        record = json.loads(item['verification.json'])
        anchor, header = item['trusted-key.bin'], item['manifest.header.bin']
        anchors.add(anchor)
        view = root_policies.View()
        require(verify(header, len(header), anchor, 1, ctypes.byref(view)) == 0 and not view.hashes and
                bytes(view.volume_uuid) == identity.bytes and bytes(view.image_sha256).hex() == digest and
                view.generation == record['generation'] and view.image_bytes == record['image_bytes'] and
                view.block_count == record['blocks_verified'], f'{name}: invalid signed reference header')
        require(not any((folder / n).exists() for n in ('manifest.bin', 'hashes.bin')), 'review new full policies')
        reports[name] = {'signed_header_sha256': hashlib.sha256(header).hexdigest(), 'image_bytes': view.image_bytes,
                         'table_bytes_required': 32 * view.block_count, 'table_present': False,
                         'signature_verified': True, 'image_verified_locally': False}
    require(len(anchors) == 1, 'mismatched public anchors')
    return reports, hashlib.sha256(anchors.pop()).hexdigest()


def assemble(out):
    """Read only the original compile records; all adaptation and outputs go to a sibling tree."""
    src = out / 'tree'
    work = out / 'storage-runtime'
    require(not work.is_symlink(), 'unexpected storage runtime workspace')
    work.mkdir(exist_ok=True)
    for directory in ('scripts/unixnu', 'drivers', 'kits', 'refer', 'build', '.cache'):
        (work / directory).mkdir(parents=True, exist_ok=True)
    for name in ('build-sheng-source-storage.py', 'build-sheng-source-drivers.py', 'prepare-storage-headers.py',
                 'kernel_target.py', 'unixnu/__init__.py', 'unixnu/util.py', storage.ADAPTER.name):
        original = storage.ADAPTER if name == storage.ADAPTER.name else CORE / 'scripts' / name
        require(sha(src / 'scripts' / name) == sha(original), f'{name} script drift')
        shutil.copyfile(original, work / 'scripts' / name)
    links = {'drivers/' + name: CACHE / name for name in DRIVERS}
    links.update({'kits/VerifiedRoot': CACHE / 'VerifiedRoot', 'refer/IOStorageFamily': CACHE / 'IOStorageFamily',
                  'build/xnu': src / 'build/xnu', '.cache/xnu-work': src / '.cache/xnu-work'})
    for name, source in links.items():
        path = work / name
        if not path.is_symlink():
            path.symlink_to(source, target_is_directory=True)
        require(path.resolve(strict=True) == source.resolve(strict=True), name)
    return work


def environment():
    spec = toml(PROFILE)
    require(spec['ipsw']['build'] == '26C5035r' and spec['os']['arch'] == 'arm64e' and
            spec['os']['ios_version'] == '27.0', 'unexpected OS')
    env = {k: v for k, v in os.environ.items() if not k.startswith(('XNU_', 'UNIXNU_', 'SP11_', 'PYTHON'))}
    env.update(UNIXNU_DEVICE=str(SP), SP11_STORAGE_REFERENCE=str(storage.REFERENCE), SP11_ROOT_POLICIES=str(POLICIES),
               UNIXNU_XNU_ARCH='arm64e', UNIXNU_XNU_TARGET='macosx', UNIXNU_IOS_VERSION='27.0',
               UNIXNU_IPSW_BUILD=spec['ipsw']['build'], UNIXNU_SOURCE_STORAGE_POLICIES=','.join(WINDOWS),
               PYTHONDONTWRITEBYTECODE='1')
    for name in WINDOWS:
        prefix = 'UNIXNU_ROOT_' + name.upper()
        env[prefix + '_SHA256'] = spec['root'][name.lower() + '_image_sha256']
        env[prefix + '_UUID'] = spec['root'][name.lower() + '_volume_uuid']
    return env


def build(work):
    env = environment()
    for external in (False, True):
        if external:
            env['XNU_SOURCE_STORAGE_TABLES'] = 'userdata'
        result = subprocess.run([sys.executable, '-B', work / 'scripts' / storage.ADAPTER.name], cwd=work, env=env,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=240, check=False)
        (work / ('external.log' if external else 'full.log')).write_text(result.stdout)
        if not external:
            require(result.returncode and 'FileNotFoundError:' in result.stdout and
                    str(POLICIES / 'OS/manifest.bin') in result.stdout, 'expected full policy failure: ' + result.stdout[-1200:])
            print('expected: default full policy lacks OS/manifest.bin')
        else:
            require(not result.returncode, result.stdout[-4000:])
            print('external tables, compile only:', result.stdout.strip())


def static_link(work, rebuild):
    """Force the exact archive into a derivative of the board ABI link. No enablement or deployment."""
    tree = work.parent / 'tree'
    dest = work / 'static'
    dest.mkdir(exist_ok=True)
    kernel = dest / 'mach.development.bcm2837'
    files = list(map(Path, (tree / bootstrap.OBJ / 'link.filelist').read_text().splitlines()))
    cmd = bootstrap.link_argv(tree, files, kernel, 'collection-abi')
    cmd.append('-Wl,-force_load,' + str(work / 'build/sheng-source-storage/libShengSourceStorage.a'))
    if rebuild:
        (dest / 'link.argv.json').write_text(json.dumps(cmd, indent=2))
        with (dest / 'link.log').open('w') as log:
            subprocess.run(cmd, cwd=tree, stdout=log, stderr=subprocess.STDOUT, check=True, timeout=180)
        sealer = tree / 'scripts/seal-source-crypto-kernel.py'
        require(sha(sealer) == sha(CORE / 'scripts' / sealer.name), 'sealer drift')
        subprocess.run([sys.executable, '-B', sealer, kernel], env=environment(), cwd=tree, check=True, timeout=120)
    require(json.loads((dest / 'link.argv.json').read_text()) == cmd, 'storage ABI recipe')
    verified = bootstrap.verify_kernel(kernel, 'collection-abi')
    symbols = bootstrap.defined_symbols(kernel)
    required = {'_native_source_storage_start', '_native_verified_block_root_authorized', '_native_source_root_policies_load',
                '_sp11NvmeRootRead4k', '_sp11NvmeRootWrite4k', '_sp11NvmeRootSyncCache', '_vr_open', '_vr_verify_block'}
    require(required <= symbols and 'libShengSourceStorage.a' in verified['linked_archives'], 'storage ABI symbols')
    # Presence in the link is NOT a call site. The selected series lacks sheng's post-vfsinit patch.
    hooks = {}
    for stem, switches in [('bsd_init', ['XNU_OWNER_ROOT_AUDIT=0', 'XNU_OWNER_ROOT_TRUST=0']),
                           ('kern_exec', ['XNU_NATIVE_RAM_BLOCK=0', 'XNU_OWNER_DATA_MOUNT=0'])]:
        unit = tree / bootstrap.OBJ / 'bsd/DEVELOPMENT' / (stem + '.o')
        args = json.loads(unit.with_suffix('.o.json').read_text().strip().rstrip(','))['arguments']
        require(set(switches) <= set(args) and '_native_source_storage_start' not in
                run('xcrun', 'nm', '-uj', unit).splitlines(), 'unexpected storage enablement')
        hooks[stem] = switches
    return {'sha256': verified['sha256'], 'archive_linked': True, 'bsd_storage_callsite': False,
            'disabled_flags': hooks, 'boot_tested': False, 'prelinked': False}


def audit(work, anchor):
    folder = work / 'build/sheng-source-storage'
    report = json.loads((folder / 'report.json').read_text())
    archive = folder / 'libShengSourceStorage.a'
    target = load_target()
    require(report['target'] == target.TRIPLE and not report['runtime_qualified'] and
            report['archive_sha256'] == sha(archive) == sha(work / 'build/sheng-ufs/libShengUfs.a') and
            report['trusted_key_sha256'] == anchor and run('xcrun', 'lipo', '-archs', archive) == 'arm64e', 'archive report')
    adapted = work / 'build/sp11-nvme-storage-sources'
    hashes = storage.transforms()['after_sha256']
    for name in (*storage.UFS, 'SourceStorage.cpp', 'SourceRootPolicies.cpp'):
        require(sha(adapted / name) == hashes[('ShengUfs/' if name in storage.UFS else '') + name], name)
    headers = report['headers']
    require(headers['source_revision'] == PINS['IOStorageFamily'][1] and not headers['qualification'] and
            headers['headers'] == {p.name: sha(p) for p in (CACHE / 'IOStorageFamily').glob('*.h')}, 'public headers')
    for name, digest in headers['headers'].items():
        require(sha(folder / 'headers/include/IOKit/storage' / name) == digest, name)
    require(sha(folder / 'headers/include/TargetConditionals.h') == headers['target_conditionals_sha256'], 'SDK')
    bundle = folder / 'root-policies.bin'
    expected = struct.pack('<8sQQQ', b'VROOTB01', 1, 3, 1712) + b''.join(
        struct.pack('<QQ', 80 + 544 * i, 544) for i in range(3))
    expected += b''.join((POLICIES / n / 'manifest.header.bin').read_bytes() for n in WINDOWS)
    require(bundle.read_bytes() == expected and sha(bundle) == report['policy_bundle_sha256'], 'signed header bundle')
    members = [s for s in run('xcrun', 'ar', 't', archive).splitlines() if s.endswith('.o')]
    require(members == [n + ('.late' if n in UNITS[:3] else '') + '.o' for n in UNITS], 'archive membership')
    outputs, exports, imports = {}, set(), set()
    sources = {Path(k).stem: Path(k) for k in report['sources']}
    require(set(sources) == set(UNITS) and len(report['sources']) == len(UNITS), 'archive source set')
    for name, member in zip(UNITS, members):
        source = sources[name]
        require(sha(source) == report['sources'][str(source)], name)
        cmd = json.loads((folder / (name + '.command.json')).read_text())
        require(cmd.count(str(source)) == 1 and cmd[cmd.index('-o')+1] == str(folder / (name + '.o')) and
                {'-DNATIVE_VERIFIED_BLOCK=1', '-DNATIVE_VERIFIED_POLICY_HANDOFF=1', '-DNATIVE_VERIFIED_BLOCK_MULTI_POLICY=1',
                 'XNU_TARGET_OS_OSX', '-mgeneral-regs-only', str(folder / 'macos-target.h')} <= set(cmd), 'ABI flags: '+name)
        obj = folder / member
        target.check_object(obj.read_bytes(), name)
        require(obj.read_bytes() == subprocess.check_output(['xcrun', 'ar', 'p', archive, member], timeout=30), member)
        exports.update(bootstrap.defined_symbols(obj))
        imports.update(run('xcrun', 'nm', '-uj', obj).splitlines())
        if name in UNITS[:3]:
            require('__GLOBAL__sub_I_' + name + '.cpp' in exports and '__mod_init_func' not in
                    run('xcrun', 'otool', '-l', obj), 'late constructor: ' + member)
        outputs[member] = {'source_sha256': sha(source), 'warnings': (folder / (name+'.log')).read_text().count('warning:')}
    require({'_sp11NvmeRootRead4k', '_sp11NvmeRootWrite4k', '_sp11NvmeRootSyncCache', '_native_source_storage_start',
             '_vr_open', '_vr_open_header', '_vr_verify_block', '_vr_xnu_crypto'} <= exports, 'storage API')
    board = sorted(s for s in imports - exports if s.startswith('_sp11_'))
    require('_sp11_nvme_flush' in board and (work / 'full.log').read_text().count('FileNotFoundError:') == 1,
            'board dependency or baseline')
    return {'archive_sha256': sha(archive), 'target': target.TRIPLE, 'members': outputs, 'public_headers': len(headers['headers']),
            'header_bundle_bytes': len(expected), 'header_bundle_sha256': sha(bundle), 'reference_anchor_sha256': anchor,
            'board_imports': board, 'write_capable': True, 'runtime_qualified': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('workspace', type=Path)
    parser.add_argument('--build', action='store_true')
    parser.add_argument('--record', action='store_true')
    args = parser.parse_args()
    for name in INPUTS:
        check(name)
    out = args.workspace.resolve(strict=True) / 'out'
    with tempfile.TemporaryDirectory() as tmp:
        lib, summary = host_provider(Path(tmp).resolve())
        headers, anchor = reference_headers(lib)
        print('verified signed headers for', *headers, '(images and full hash tables not evaluated here)')
    if args.build:
        build(assemble(out))
    report = audit(out / 'storage-runtime', anchor)
    summary.update(static_board_link=static_link(out / 'storage-runtime', args.build),
                   reference_headers=headers, archive=report, revisions={k: PINS[k][1] for k in INPUTS},
                   scope='host verification and static link only; third-party public anchor, not installation trust')
    content = json.dumps(summary, indent=2, sort_keys=True)+'\n'
    require(not re.search('/(Users|home|private|nix|tmp)/', content), 'unexpected local path')
    path = ROOT / 'evidence/storage-runtime.json'
    if args.record:
        path.write_text(content)
    require(path.read_text() == content, 'storage evidence drift')
    print('PASS: audited SP11 storage archive, never linked into the read-only probe')


if __name__ == '__main__':
    main()
