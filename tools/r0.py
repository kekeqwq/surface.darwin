"""Offline R0 resolver. The device and output tree are always temporary copies."""
import hashlib
import shutil
import sys
import tomllib
from types import SimpleNamespace

from sources import CACHE, PINS, check, git

SP = CACHE / 'sp11/unixnu/sp11'
CORE = CACHE / 'core'
OS = 'macos-27.3-26C5035r'
YOGA = {
    'patches/xnu/hamoa-oryon-smp.patch': '4046d6e2fac0df009a1d3218c78be5b84ce3940e6f1c8790dee1cf457fd47408',
    'patches/xnu/macos-4k-stack-alignment.patch': 'c983294e0dc0e7076756d8df2f513e63906b733ac6c49329f7d513e627e5eb3c',
    'patches/armcpu/hamoa-12-cpu.patch': '70077fff052f0337ed8f3e20cbf2f4b8f3f9a8f1046a732f343b29aaa1f144bd',
}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def toml(path):
    return tomllib.loads(path.read_text())


def context(tmp):
    for name in PINS:
        check(name)
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(CORE / 'scripts'))
    from unixnu import components, feeds, profiles
    tmp = tmp.resolve()
    device = tmp / 'board'
    shutil.copytree(SP, device)
    raw = toml(device / 'board.toml')
    ctx = SimpleNamespace(root=CORE, device=device, board=raw, raw_board=raw, name=raw['board']['name'],
                          schema_version=raw['schema_version'], lock_path=tmp / 'unixnu.lock',
                          work=tmp / 'out', tree=tmp / 'out/tree', feeds_dir=tmp / 'feeds',
                          args=SimpleNamespace(local_module=['soc:sm8750=' + str(CACHE / 'soc')], local=None))
    ctx.board = profiles.load(ctx, allow_fetch=False)
    require(ctx.board['os']['name'] == OS, 'unexpected OS profile')
    # An empty submodule directory counts as a local module in feeds.resolve. Mount
    # checked gitlink pins explicitly instead of running recursive submodule update.
    for spec in components.selected(ctx):
        name = spec['id']
        require(git(CORE, 'rev-parse', 'HEAD:' + spec['path']) == spec['revision'] == PINS[name][1], name)
        ctx.args.local_module.append(f"{spec['kind']}:{name}={CACHE / name}")
    modules = feeds.resolve(ctx)
    for (_, name), mod in modules.items():
        if mod.source and name in PINS:
            repo, rev = PINS[name]
            require((mod.source['git'], mod.source['commit']) == (f'https://github.com/{repo}.git', rev), name)
            mod.path, mod.commit = CACHE / name, rev
    return ctx


def origin(ctx, path):
    if path.is_relative_to(ctx.device):
        path = SP / path.relative_to(ctx.device)
    return path.relative_to(CACHE).as_posix()


def overlay(ctx):
    """Only the two declared XNU references. Never alter recipes or the checked out board."""
    for rel, digest in YOGA.items():
        source = CACHE / 'yoga' / rel
        require(sha(source) == digest, rel)
        if rel.startswith('patches/xnu/'):
            dst = ctx.device / rel
            require(not dst.exists(), rel)
            shutil.copyfile(source, dst)


def series(ctx):
    from unixnu import profiles
    for ref in ctx.board['kernel']['patch_series']:
        path = profiles.resolve_path(ctx, ref)
        for number, line in enumerate(path.read_text().splitlines(), 1):
            entry = line.strip()
            if not entry or entry.startswith('#'):
                continue
            if entry.startswith('component:') or entry.partition(':')[0] in ctx.profile_roots:
                patch = profiles.resolve_path(ctx, entry, ctx.modules)
            else:
                patch = path.parent / entry
            yield path, number, patch.resolve()
