"""Materialize the Data template projection as a synthetic seed tree.

Uses the same pinned OS catalogs as boot_layout.py, projects the template
(boot_view.project), then writes an empty-file / symlink / directory tree
under build/data-seed/. No file content, no firmlink mounts, no APFS.
Verification walks the written tree back against the projection plan.
"""
import os
from pathlib import Path

import boot_media
import boot_view
import triad_fixture
from r0 import require
from sources import ROOT

OUT = ROOT/'build/data-seed'


def materialize(plan, links, out):
    require(not out.exists(), 'exclusive seed output')
    out.mkdir(parents=True, mode=0o700)
    for path, (action, inode, kind) in sorted(plan.items()):
        target = out/path[1:]
        if kind == boot_view.DIR:
            target.mkdir(parents=True, exist_ok=True)
        elif kind == boot_view.LINK:
            target.parent.mkdir(parents=True, exist_ok=True)
            os.symlink(links[inode], target)
        elif kind == boot_view.REG:
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open('xb'):
                pass
        else:
            raise ValueError('unexpected template kind')
    return out


def verify(plan, links, out):
    seen = {}
    for path in sorted(plan):
        target = out/path[1:]
        require(target.exists() or target.is_symlink(), 'seed missing '+path)
        kind = plan[path][2]
        if kind == boot_view.DIR:
            require(target.is_dir() and not target.is_symlink(), 'seed dir mismatch '+path)
        elif kind == boot_view.LINK:
            require(target.is_symlink() and os.readlink(target) == links[plan[path][1]], 'seed link mismatch '+path)
        elif kind == boot_view.REG:
            require(target.is_file() and not target.is_symlink() and target.stat().st_size == 0,
                    'seed file mismatch '+path)
        seen[path] = kind
    require(len(seen) == len(plan), 'seed plan drift')
    return len(seen)


def main():
    require(os.geteuid() != 0, 'non-root local seed only')
    _, headers, records = triad_fixture.references()
    with boot_media.catalogs(headers, records) as sources:
        lower = sources['OS']
        data, plan, info = boot_view.project(lower.tree, lower.catalog)
    count = verify(plan, data.links, materialize(plan, data.links, OUT))
    print(f'seed written: {count} names, {len(info["actions"])} actions, seed_created=True (synthetic, empty files)')


if __name__ == '__main__':
    main()
