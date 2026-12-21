"""Reproduce A1 offline; --record is the only mode writing project evidence."""
import argparse
import collections
import csv
import hashlib
import io
import json
import re
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

import storage
from r0 import CORE, OS, SP, YOGA, context, origin, overlay, require, series, sha, toml
from sources import CACHE, PINS, ROOT, git

EVIDENCE = ROOT / 'evidence'
BSD = 'BSD-2-Clause-Patent'
APSL = 'APSL-2.0/逐文件'
LICENSE = {'sp11': 'MIT/逐文件', 'yoga': '无根许可，见 manifest 声明', 'xnu': APSL, 'trust_headers': APSL,
           'IOHIDFamily': 'APSL/逐文件', 'IOStorageFamily': APSL, 'IONetworkingFamily': APSL,
           'libplatform': 'Apache-2.0/逐文件', 'libdispatch': 'Apache-2.0/逐文件',
           'libpthread': 'APSL/Apache-2.0', 'AvailabilityVersions': 'APSL/Apache-2.0',
           'Ath12kWifi': '含 GPL-2.0/逐文件', 'QcaBluetooth': 'GPL-2.0-only/逐文件', 'edk2': BSD + '/逐文件'}
for key in ('ShengUfs', 'ufs02', 'ufs86'):
    LICENSE[key] = 'BSD-2-Clause; 核查文件 SPDX BSD-2-Clause-Patent'


def repo_url(repo):
    return 'https://github.com/' + repo


class Table:
    def __init__(self):
        self.stream = io.StringIO()
        self.writer = csv.writer(self.stream, delimiter='\t', lineterminator='\n')
        self.writer.writerow(['status', 'scope', 'source_url', 'commit', 'relative_path', 'sha256', 'license',
                              'reference', 'destination'])

    def entry(self, status, scope, url, commit, path, digest, license, ref, dest):
        require(status in ('存在', '缺失', '未核', '受限'), status)
        require(status != '存在' or re.fullmatch('[0-9a-f]{64}', digest), path)
        self.writer.writerow([status, scope, url, commit, path, digest, license, ref, dest])

    def add(self, path, ref, dest, scope='必需', license=None):
        name, rel = path.relative_to(CACHE).as_posix().split('/', 1)
        repo, rev = PINS[name]
        require(path.resolve().is_relative_to(CACHE / name), path)
        present = path.is_file()
        self.entry('存在' if present else '缺失', scope, repo_url(repo), rev, rel, sha(path) if present else '-',
                   license or LICENSE.get(name, BSD), ref, dest)

    def declared(self, url, revision, path, ref, dest, scope, license='未核', status='未核', digest='-'):
        self.entry(status, scope, url, revision or '-', path, digest, license, ref, dest)


def declarations(ctx, tab):
    from unixnu import feeds
    active, _ = feeds.read_sources(ctx)
    for src in [CORE / 'feeds.toml', *ctx.profile_files, SP / 'feeds.toml', CACHE / 'sheng/feeds.toml']:
        rel = origin(ctx, src)
        for spec in toml(src).get('source', []):
            key = spec['name']
            scope = '被覆盖'
            if spec['commit'] == active.get((spec['kind'], key), {}).get('commit'):
                scope = '固件' if key == 'edk2' else '必需'
            if key == 'sm8550':
                scope = '候选'
            name = 'soc' if key == 'sm8750' else key
            if name in PINS and spec['commit'] == PINS[name][1]:
                require(spec['git'] == repo_url(PINS[name][0]) + '.git', key)
                continue  # resolved checkout below, not just a declaration
            tab.declared(spec['git'], spec['commit'], spec.get('path', '.'), rel, spec['kind'] + '/' + key,
                         scope, '需核来源与适用许可' if key == 'corecrypto-2023' else '未核',
                         '受限' if key == 'corecrypto-2023' else '未核')
    specs = {s['id']: s for s in toml(CORE / 'components.toml')['component']}
    owners = {name: (f'core/components.toml:{name}', spec['path'], '必需' if spec in ctx.component_specs else '候选')
              for name, spec in specs.items() if name in PINS}
    owners.update(sp11=('PR #17', 'device=unixnu/sp11', '必需'), core=('board.toml:3', 'UniXNU', '必需'),
                  soc=('device/feeds.toml:10', 'soc:sm8750', '必需'), yoga=('manifest.json', 'overlay', '补件'),
                  phandle=('manifest.json', 'core/scripts/unixnu/devicetree.py', '修正候选'),
                  sheng=('SP11-AUDIT §3.3', 'SP11_STORAGE_REFERENCE', '候选'),
                  sm8550=('sheng/feeds.toml', 'SP11_SM8550_COMMON', '候选'),
                  edk2=('core/feeds.toml:44', 'refer/edk2', '固件'),
                  trust_headers=('profile.toml:trustcache_tag xnu-8796.101.5', 'EXTERNAL_HEADERS/TrustCache', '必需'),
                  IONetworkingFamily=('build-sp11-gui-hid.py:550 tag 188', 'refer/IONetworkingFamily', 'GUI'),
                  ufs02=('SP11-AUDIT §3.3', 'drivers/ShengUfs', '对照'), ufs86=('SP11-AUDIT §3.3', 'drivers/ShengUfs', '对照'))
    for name, (repo, rev) in PINS.items():
        ref, dest, scope = owners.get(name, (f'profiles/os/{OS}/profile.toml', 'refer/' + name, '必需'))
        # Tree listing includes recursive file paths, git modes, object ids and submodule pins; no .git timestamps.
        tree = git(CACHE / name, 'ls-tree', '-r', 'HEAD') + '\n'
        tab.entry('存在', scope, repo_url(repo), rev, '.', hashlib.sha256(tree.encode()).hexdigest(),
                  LICENSE.get(name, BSD), ref, dest)
    mu_required = active['refer', 'edk2']['submodules']
    for parent in ('core', 'sheng', 'sp11', 'edk2'):
        base = CACHE / parent
        for line in git(base, 'ls-tree', '-r', 'HEAD').splitlines():
            if not line.startswith('160000 '):
                continue
            _, _, commit, path = line.split(maxsplit=3)
            url = git(base, 'config', '-f', '.gitmodules', '--get', 'submodule.' + path + '.url')
            key = path.split('/')[-1]
            if key in PINS and PINS[key][1] == commit:
                require(url.removesuffix('.git') == repo_url(PINS[key][0]), key)
                tab.add(base / '.gitmodules', parent + ':gitlink ' + commit, path, '声明')
            else:
                scope = '固件' if parent == 'edk2' and path in mu_required else '未选入'
                tab.declared(url, commit, '.', parent + ':gitlink', path, scope)
            if parent == 'core' and key in specs and specs[key]['revision'] != commit:
                tab.declared(specs[key]['repository'], specs[key]['revision'], '.', 'core/components.toml', path, '声明不同')
    for name in ('ShengUfs', 'Ath12kWifi', 'QcaBluetooth'):
        ref = specs[name]
        require(git(CACHE / 'sheng', 'rev-parse', 'HEAD:drivers/' + name) == PINS[name][1], name)
        if ref['revision'] != PINS[name][1]:
            tab.declared(ref['repository'], ref['revision'], '.', 'core/components.toml', ref['path'], '声明不同')
    for item in json.loads((SP / 'patches/manifest.json').read_text())['items']:
        pin, path, ref = item['upstream_ref'], item['upstream_path'], 'manifest:' + item['id']
        if pin.startswith('local:'):
            if path == 'drivers/snap-qcc2072':  # gitlink, not a shipped file
                url = git(CACHE / 'sp11', 'config', '-f', '.gitmodules', '--get', 'submodule.' + path + '.url')
                tab.declared(url, git(CACHE / 'sp11', 'rev-parse', 'HEAD:' + path), '.', ref, path, item['gate'],
                             '清单声明:' + item['license'])
                continue
            key = 'sp11'
        else:
            repo, rev = pin.split('@')
            key = next((n for n, pair in PINS.items() if pair == (repo, rev)), None)
            if not key:
                tab.declared(repo_url(repo), rev, path, ref, item['target_repo'], item['gate'], item['license'])
                continue
        tab.add(CACHE / key / path, ref, item['target_repo'], item['gate'], '清单声明:' + item['license'])


def inspect_files(ctx, tab):
    for path in [*ctx.profile_files, CORE / 'components.toml', CORE / 'feeds.toml', SP / 'feeds.toml',
                 SP / 'patches/manifest.json', SP / 'porting.toml', SP / 'dts/sp11_denali.dts', SP / 'include/sp11_hw_map.h']:
        rel = origin(ctx, path)
        tab.add(CACHE / rel, 'board/profile', rel)
    for path in sorted((SP / 'scripts').glob('*.py')):
        scope = 'Stage 构建' if path.name.startswith('build-sp11-stage') else '独立工具'
        tab.add(path, 'tree.py:assemble', 'tree/scripts/' + path.name, scope)
    for path in sorted((SP / 'drivers').rglob('*')):
        if path.is_file():
            tab.add(path, 'device/scripts', 'UNIXNU_DEVICE/' + str(path.relative_to(SP)), '板源，选择见归档')
    for path in sorted((CACHE / 'sp11/tools').glob('test-sp11-unixnu-*')):
        tab.add(path, 'PR #17', 'host', '宿主测试')
    for name in ('components', 'profiles', 'config', 'feeds', 'tree', 'kernel', 'patches', 'devicetree', 'cli', 'root_policies'):
        tab.add(CORE / f'scripts/unixnu/{name}.py', 'core/unixnu', f'scripts/unixnu/{name}.py')
    for name in ('kernel_target.py', 'prepare-xnu-source.py', 'build-xnu-4k-baseline.sh', 'make-macos-data-seed.py',
                 'build-sheng-source-storage.py', 'prepare-storage-headers.py', 'build-sheng-source-drivers.py'):
        tab.add(CORE / 'scripts' / name, 'kernel/runtime', 'tree/scripts/' + name, '按目标')
    for spec in ctx.component_specs:
        for path in spec['source_files']:
            tab.add(CACHE / spec['id'] / path, 'components.toml:source_files', spec['path'] + '/' + path)
    for path in ['edk2/MdePkg/Include/Uefi/UefiSpec.h', 'edk2/MdePkg/Include/Protocol/GraphicsOutput.h',
                 'edk2/MdePkg/Include/Uefi.h', 'core/scripts/pbxproj.py', 'core/package/build.sh',
                 'DarwinBoot/DarwinBootPkg/Driver/DarwinBoot.c', 'xnu/iokit/Kernel/IODeviceTreeSupport.cpp',
                 'IOStorageFamily/IOBlockStorageDevice.cpp', 'IOHIDFamily/IOHIDFamily/IOHIDDevice.h',
                 'IONetworkingFamily/IONetworkController.h', 'GopFramebuffer/NativeLegacyDisplay.cpp',
                 'GopFramebuffer/NativeGOPPresenter.cpp', 'SoftwareAES/NativeAES.cpp', 'RamBlock/NativeRamBlock.cpp',
                 'VerifiedRoot/src/verified_root.c', 'VerifiedRoot/adapters/xnu_crypto.c', 'VerifiedRoot/include/verified_root.h',
                 'VirtioMmioBlock/VerifiedBlockPolicy.h', 'Ath12kWifi/tools/source-lock.json', 'libpthread/kern/kern_init.c']:
        tab.add(CACHE / path, 'component/adapter', path, '按目标')
    for path in sorted((CACHE / 'trust_headers/EXTERNAL_HEADERS/TrustCache').glob('*.h')):
        tab.add(path, 'prepare-xnu-source.py', 'EXTERNAL_HEADERS/TrustCache/' + path.name)
    for path in sorted((SP / 'patches').glob('*/*.patch')):
        tab.add(path, '未进入 board.kernel.patch_series', path.parent.name, '未选入', '标 MIT; 另核目标衍生条款')
    for rel in YOGA:
        tab.add(CACHE / 'yoga' / rel, 'patches/manifest.json', 'ArmCpu' if '/armcpu/' in rel else 'device/' + rel,
                '补件', '清单声明:' + (BSD if '/armcpu/' in rel else APSL))
    doc = (ROOT / 'SP11-AUDIT.md').read_text()
    for digest, rel in re.findall(r'^([0-9a-f]{64})  (\S+)$', doc, re.MULTILINE):
        if not rel.startswith('tools/stage1-kernel/'):
            require(sha((CORE if rel.startswith('profiles/') else SP) / rel) == digest, rel)
    for suffix, label in [('kernelcache', 'kernel/prelink'), ('OS', 'root'), ('SystemOS', 'root'), ('App', 'root')]:
        digest = (ctx.board['kernel']['prelink']['kernelcache_sha256'] if suffix == 'kernelcache'
                  else ctx.board['root'][suffix.lower() + '_image_sha256'])
        tab.declared(ctx.board['ipsw']['url'], '', suffix, 'profile.toml:' + label, label, '专有输入',
                     'Apple 专有; 仅声明摘要', '受限', digest)
    for path in ('gen70500_gmu.bin', 'gen70500_sqe.fw', 'qcdxkmsuc8380.mbn', 'WCN7850/board+firmware', 'Bluetooth firmware'):
        tab.declared('-', '', path, 'SP11 GPU/Wi-Fi/BT builders', '外部固件', '可选', '厂商许可待核', '受限')
    tab.declared('-', '', 'a6xx_gmu.c', 'build-sp11-adreno-x185.py', 'SP11_LINUX_X1E_DIR', 'GPU', '逐文件核查')


def stages(ctx, tab):
    from unixnu import config, kernel, profiles, tree
    tree.assemble(ctx, ctx.modules)
    kernel.preflight(ctx)
    archives = []
    for kind, recipe in kernel.archive_plan(ctx):
        args = recipe['build'] if kind == 'component' else shlex.split(recipe)
        src = ctx.tree / 'scripts' / args[0]
        base = SP if (SP / 'scripts' / args[0]).is_file() else CORE
        original = base / 'scripts' / args[0]
        require(not src.is_symlink() and sha(src) == sha(original), args[0])
        tab.add(original, f'kernel.archives[{len(archives)}]', 'tree/scripts/' + src.name)
        archives.append(' '.join(args))
    # Import *only* the target helper; no archive builders execute.
    env = kernel.version_env(ctx.modules, ctx)
    target = subprocess.check_output([sys.executable, '-B', '-S', '-c', 'import kernel_target as t;print(t.TRIPLE)'],
                                     cwd=ctx.tree / 'scripts', env=env, text=True).strip()
    require(target == 'arm64e-apple-ios27.0', target)
    paths = [profiles.resolve_path(ctx, s) for s in ctx.board['kernel']['config_fragments']]
    paths.append(ctx.device / 'configs' / ctx.board['kernel']['defconfig'])
    chunks = []
    for path in paths:
        config.parse_config(path.read_text())
        chunks.append(path.read_text().rstrip() + '\n')
        tab.add(CACHE / origin(ctx, path), 'config_fragments → defconfig', 'out/.config')
    text = '\n'.join(chunks)
    options = config.parse_config(text)
    args = ctx.board['payload']['kernel_args']
    record = 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'
    require(not (ctx.tree / record).exists(), 'unexpected prior XNU build')
    for module in ('ShengUfs', 'RamBlock', 'VirtioMmioBlock', 'GopFramebuffer', 'SoftwareAES'):
        require(not (ctx.tree / 'drivers' / module).exists(), f'{module} unexpectedly selected')
    require(not (ctx.tree / 'kits/VerifiedRoot').exists(), 'VerifiedRoot unexpectedly selected')
    return {'archive_commands': archives, 'target': target, 'config_sha256': hashlib.sha256(text.encode()).hexdigest(),
            'options': options, 'board_args': args, 'stage1_menu_args': ['smp=0' if s == 'smp=1' else s for s in args],
            'selected': [s['id'] for s in ctx.component_specs], 'absent_compile_record': record}


def patch_test(ctx, tab, tmp):
    from unixnu import patches, util
    counts, gaps = collections.Counter(), []
    inputs = list(series(ctx))
    for i, (src, line, patch) in enumerate(inputs, 1):
        ref = origin(ctx, src)
        if not counts[ref]:
            tab.add(CACHE / ref, 'board.toml:kernel.patch_series', 'patch plan')
        counts[ref] += 1
        tab.add(CACHE / origin(ctx, patch), f'{ref}:{line}', f'xnu[{i:03d}]', '必需', 'XNU 衍生/逐文件')
        if not patch.is_file():
            gaps.append((i, patch))
    require([i for i, _ in gaps] == [77, 145], 'unexpected gaps')
    errors = []
    for _, patch in gaps:
        try:
            patches.plan(ctx, ctx.modules)
        except util.Error as exc:
            require(f'patch missing: {patch}' in str(exc), exc)
            errors.append(str(exc).replace(str(ctx.device), 'device'))
        else:
            raise ValueError('unmodified plan unexpectedly succeeded')
        # Expose the second missing input only after verifying the first independently.
        if patch == gaps[0][1]:
            rel = patch.relative_to(ctx.device).as_posix()
            candidate = CACHE / 'yoga' / rel
            require(sha(candidate) == YOGA[rel], rel)
            patch.write_bytes(candidate.read_bytes())
    gaps[0][1].unlink()  # temporary copy only
    overlay(ctx)
    order = patches.plan(ctx, ctx.modules)
    require(order == [p for _, _, p in inputs], 'order differs from native plan')
    # A disposable Git index only. No script from the resulting kernel tree runs.
    git(tmp, 'clone', '--quiet', '--shared', '--no-checkout', str(CACHE / 'xnu'), 'index')
    idx = tmp / 'index'
    git(idx, 'read-tree', 'HEAD')
    for path in order:
        git(idx, 'apply', '--cached', str(path))
    result = {'clean_plan_errors': errors, 'series': counts, 'overlay_patch_count': len(order),
              'xnu_before': git(idx, 'rev-parse', 'HEAD^{tree}'), 'xnu_after_index_only': git(idx, 'write-tree')}
    for module, path in [('ArmCpu', CACHE / 'yoga/patches/armcpu/hamoa-12-cpu.patch'),
                         ('ArmDTPlatform', SP / 'patches/arm-dt-platform/sp11-pm-register-device.patch'),
                         ('GopFramebuffer', SP / 'patches/gop-framebuffer/sp11-dpu-dynamic-boot-iova.patch')]:
        try:
            git(CACHE / module, 'apply', '--check', str(path))
        except subprocess.CalledProcessError:
            result[module + '_apply_check'] = 'FAIL'
        else:
            result[module + '_apply_check'] = 'PASS (not selected)'
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--record', action='store_true')
    args = parser.parse_args()
    tab = Table()
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        ctx = context(tmp)
        declarations(ctx, tab)
        inspect_files(ctx, tab)
        result = {'stages': stages(ctx, tab), 'patches': patch_test(ctx, tab, tmp), 'storage': storage.inspect(ctx, tab.add)}
        print(json.dumps(result['patches'], indent=2))
    for name, text in [('r0.tsv', tab.stream.getvalue()), ('r0.json', json.dumps(result, indent=2, sort_keys=True) + '\n')]:
        path = EVIDENCE / name
        if args.record:
            EVIDENCE.mkdir(exist_ok=True)
            path.write_text(text)
        require(path.read_bytes() == text.encode(), f'evidence drift: {name}')
        print(name, sha(path))


if __name__ == '__main__':
    main()
