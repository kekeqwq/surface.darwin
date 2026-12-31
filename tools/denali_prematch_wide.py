"""Build a virt-only sibling. Two logical 2880x32 banks wholly inside the existing 800x600 ramfb."""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import denali_interval_layout as layout
import denali_interval_tcg as tcg
import denali_interval_wide as base_wide
import denali_prematch_tcg as paired
from denali_interval import ORIGINAL, PROFILE, execute, field, one
from r0 import require, sha
from sources import ROOT, check

BASE = paired.WINDOW/PROFILE
ENTRY = base_wide.ENTRY
PHYSICAL = base_wide.PHYSICAL
PITCH, START, SIZE = base_wide.PITCH, base_wide.START, base_wide.SIZE
LINK = '75220d77dc7f361b524ab5769670025bf652ad0369fc35ada75ec6655659ae45'
LIST = 'b8d8f35db33a7596dfb17faee48b97be99250990df9530d9280f00ca7cccb936'


def sources():
    files = base_wide.sources()
    require(sha(BASE/'link.argv.json') == LINK and sha(BASE/'link.filelist') == LIST and
            sha(BASE/'denali_interval.h') == sha(paired.build.HEADER) == paired.build.PINS[paired.build.HEADER],
            'prematch inputs')
    files['denali_interval.h'] = paired.build.HEADER.read_text()
    files['arm_init.c'] = one(files['arm_init.c'], 'sample || step > 135', 'sample || step > 137')
    read = one(files['denali_interval_wide.inc'], 'All 270 samples', 'All 273 samples')
    read = one(read, 'i < 270;', 'i < 273;')
    files['denali_interval_wide.inc'] = one(read, '''    } else {
        x = i == 268 ? 0 : 95;''', '''    } else if (i >= 270) {
        y = 48;
        x = i == 270 ? 614 : i == 271 ? 630 : 639;
    } else {
        x = i == 268 ? 0 : 95;''')
    return files


def members(dest):
    rows = (BASE/'link.filelist').read_text().splitlines()
    require(len(rows) == 1090 and paired.build.members(rows) == paired.MEMBERS[1], 'different narrow kernel')
    for old in (ORIGINAL/'start.o', BASE/'arm_init.o'):
        require(rows.count(str(old)) == 1, 'wrong linked object')
        rows[rows.index(str(old))] = str(dest/old.name)
    return rows


def build():
    require(os.geteuid() and shutil.disk_usage(ROOT).free > (12 << 30)+(560 << 20), 'non-root and wide build space')
    paired.qualify()
    files = sources()
    work = Path(tempfile.mkdtemp(prefix='prematch-wide-', dir=ROOT/'build'))
    print('work:', work, flush=True)
    dest = work/PROFILE
    dest.mkdir()
    (work/'tree').symlink_to(field.TREE, target_is_directory=True)
    env = dict(field.runtime.environment(), ZERO_AR_DATE='1')
    for name, text in files.items():
        with (dest/name).open('x') as f:
            f.write(text)
    for name, original in (('start', ORIGINAL/'start.s'), ('arm_init', BASE/'arm_init.c')):
        args = json.loads(original.with_suffix('.argv.json').read_bytes())
        obj = dest/(name+'.o')
        require(args[2:5] == [str(original), '-o', str(original.with_suffix('.o'))] and
                not any(x.startswith('-M') for x in args), 'unexpected compiler recipe')
        args[2:5] = [str(dest/original.name), '-o', str(obj)]
        if name == 'arm_init':
            require(args[-2:] == ['-DDENALI_COUNTS_WINDOW_TCG=1', f'-ffile-prefix-map={BASE}=/denali/prematch'],
                    'other narrow build')
            args[-1:] = ['-DDENALI_INTERVAL_WIDE_TCG=1', f'-ffile-prefix-map={dest}=/denali/pmwide']
        execute(dest, name, args, field.OBJ/'osfmk/DEVELOPMENT', env)
        os.utime(obj, (1577836800, 1577836800))
    rows = members(dest)
    (dest/'link.filelist').write_text('\n'.join(rows)+'\n')
    args = [arg.replace(str(BASE)+'/', str(dest)+'/') for arg in json.loads((BASE/'link.argv.json').read_bytes())]
    native = dest/'mach.development.bcm2837'
    require(args[args.index('-o')+1] == str(native) and str(dest/'link.filelist') in args and
            '-Wl,-map,'+str(dest/'mach.development.map') in args, 'non-private output')
    execute(dest, 'link', args, field.TREE, env)
    seal = field.TREE/'scripts/seal-source-crypto-kernel.py'
    require(sha(seal) == sha(check('core')/'scripts'/seal.name), 'other sealer')
    subprocess.run([sys.executable, '-B', seal, native], cwd=field.TREE, env=env, check=True, timeout=120)
    field.collection.build(work, PROFILE, *field.collection.inputs(False))
    image = layout.fileset(work)
    report = json.loads(image.with_name('verified.json').read_bytes())
    require(sha(image) == report['sha256'] and sha(image) not in (layout.WIN_IMAGE, layout.pins.IMAGE) and
            sha(image.with_name('kernel.macho.trustcache')) == layout.STOCK and report['bytes'] == 0x8804000 and
            report['missing'] == report['branches'] == report['stubbed'] == 0 and report['members'] == 80 and
            report['entry'] == hex(ENTRY) and PHYSICAL == tcg.span.ENTRY+4096 == 0x4cb98488 and
            report['text_delta'] == 0x4648000 and report['native_sha256'] == sha(native) and
            tcg.c2.addresses(native, report['text_delta'])['__start'] == ENTRY, 'different wide layout')
    layout.branch(image.read_bytes(), ENTRY-tcg.span.VA, 0x4b9605c, 5)
    for p in (image, native, dest/'mach.development.map', dest/'start.o', dest/'arm_init.o'):
        print(p.name, sha(p), flush=True)
    print('members', hashlib.sha256(b''.join(bytes.fromhex(sha(Path(p))) for p in rows)).hexdigest())
    return work


if __name__ == '__main__':
    os.umask(0o077)
    require(len(sys.argv) == 1, 'fixed private wide fixture only')
    for _ in range(2):
        build()
