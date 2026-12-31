"""Build a virt-only sibling. Two logical 2880x32 banks wholly inside the existing 800x600 ramfb."""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import denali_interval as src
import denali_interval_layout as layout
import denali_interval_tcg as tcg
from denali_interval import ORIGINAL, PROFILE, execute, field, one
from r0 import require, sha
from sources import ROOT, check

BASE = tcg.WINDOW/PROFILE
SCREEN = tcg.gop.screen
PITCH, HEIGHT = 2880*4, 64
SIZE = PITCH*HEIGHT
START = SCREEN.FB+SIZE
# Only this sibling grew past the alignment boundary before start.o.
ENTRY = 0xfffffff00bb98488
PHYSICAL = tcg.span.PA+ENTRY-tcg.span.VA
INCLUDE = '5d3118e6b51d223fe0945c6d24071b4fd7ad7c1ab208a46108dfd52c1fc78d5c'
PINS = {ORIGINAL/'start.s': '427c3dda1bbffe314cf1a84b2744e7592d7a3d0c338d51f841961882a722737b',
        ORIGINAL/'start.argv.json': '3dcecc9a07f17a37873f48a9d0dc5d0ce58ce168d787667bc27383cc65eddd98',
        BASE/'arm_init.argv.json': 'dcb682b92a3e9e8f5297ff2d0ffdb033017dbde25f168b17ecffb00e77ab8e19',
        BASE/'link.argv.json': 'e7235d713eef0fed1bec3fffd383186fea532d98f2b49b8dba4b2a2dd0190daa',
        BASE/'link.filelist': 'd3de343ba2db84a3caadaff396d86b7c679e468946b25898aaf9500a6a3d8e23',
        ROOT/'probe/denali_counts_window.inc': tcg.gop.INCLUDE, ROOT/'probe/denali_interval_wide.inc': INCLUDE}


def sources():
    require(all(sha(path) == pin for path, pin in PINS.items()), 'different wide control inputs')
    require(SCREEN.FB == 0x7c7a0000 and SIZE == 180*4096 and START == 0x7c854000 and
            START+SIZE < SCREEN.FB+SCREEN.SIZE < SCREEN.BASE+SCREEN.RAM, 'not wholly inside the fixed virt GOP')
    # Keep real boot args and the GOP mode. Reject the board; use a logical stride only for the test aperture.
    orig = (ROOT/'probe/denali_vm_display_table.inc').read_text()
    table = one(orig, '''    b.eq Ldisplay_denali
    mov x5, #0x7c7a0000
    mov x6, #3200
    b Ldisplay_geometry
Ldisplay_denali:
    mov x5, #0xe4800000
    mov x6, #11520
Ldisplay_geometry:''', '''    b.eq Lnarrow_stop
    mov x5, #0x7c7a0000
    mov x6, #3200''')
    table = one(table, '    add x3, x3, x4, lsl #6', '    mov x4, #11520\n    add x3, x3, x4, lsl #6')
    assembly = one((ORIGINAL/'start.s').read_text(), orig, table)
    query = one((ROOT/'probe/denali_counts_window.inc').read_text(), 'i < 50;', 'i < 180;')
    query = one(query, '64*3200', '64*11520')
    query = one(query, 'mapped == 50;', 'mapped == 180;')
    arm = src.source('arm_init', False)
    arm = one(arm, '#include "denali_interval.h"', '#include "denali_interval.h"\n'
              '#include "denali_counts_window.inc"\n#include "denali_interval_wide.inc"')
    arm = one(arm, '(!sample && step > 135) || (step >= 26 && args->physBase != 0x880004000ULL)',
              'sample || step > 135 || args->physBase != 0x48004000')
    arm = one(arm, '''const uint64_t row = args->Video.v_rowBytes;
	const uint64_t fb = args->Video.v_baseAddr;
	if (!((pa == 0x48004000 && row == 3200 && fb == 0x7c7a0000) ||
	    (pa == 0x880004000ULL && row == 11520 && fb == 0xe4800000))) return false;''', '''const uint64_t row = 11520;
	const uint64_t fb = args->Video.v_baseAddr;
	if (pa != 0x48004000 || fb != 0x7c7a0000 || args->Video.v_rowBytes != 3200 ||
	    args->Video.v_width != 800 || args->Video.v_height != 600) return false;''')
    arm = one(arm, '== fb+64*row+bank;', '''== fb+64*row+bank &&
	    (!(interval || (requested >= 46 && requested <= 49)) || denali_window_query(step, root));''')
    arm = one(arm, 'if (args->physBase != 0x880004000ULL) {', 'if (args->physBase != 0x48004000) {')
    arm = one(arm, 'pa == 0x880004000ULL && requested >= 9', 'pa == 0x48004000 && requested >= 9')
    arm = one(arm, '''                        __atomic_load_n(&denali_field_phase, __ATOMIC_RELAXED));
                } else if (mapped) {''', '''                        __atomic_load_n(&denali_field_phase, __ATOMIC_RELAXED));
                    if (interval || (requested >= 46 && requested <= 49))
                        denali_wide_readback((volatile const unsigned *)(uintptr_t)label, requested);
                } else if (mapped) {''')
    return {'start.s': assembly, 'arm_init.c': arm, 'denali_counts_window.inc': query,
            'denali_interval_wide.inc': (ROOT/'probe/denali_interval_wide.inc').read_text(),
            **{k: src.source(k, False) for k in (*src.HEADERS, 'denali_interval.h')}}


def members(dest):
    rows = (BASE/'link.filelist').read_text().splitlines()
    require(len(rows) == 1090 and sha(BASE/'link.filelist') == PINS[BASE/'link.filelist'], 'different sibling')
    for old in (ORIGINAL/'start.o', BASE/'arm_init.o'):
        require(rows.count(str(old)) == 1, 'wrong linked object')
        rows[rows.index(str(old))] = str(dest/old.name)
    return rows


def build():
    require(os.geteuid() and shutil.disk_usage(ROOT).free > (12 << 30)+(560 << 20), 'non-root and wide build space')
    layout.verify()
    files = sources()
    work = Path(tempfile.mkdtemp(prefix='interval-wide-', dir=ROOT/'build'))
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
            require(args[-2:] == ['-DDENALI_COUNTS_WINDOW_TCG=1', f'-ffile-prefix-map={BASE}=/denali/interval'],
                    'other narrow build')
            args[-1:] = ['-DDENALI_INTERVAL_WIDE_TCG=1', f'-ffile-prefix-map={dest}=/denali/wide']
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
    build()
