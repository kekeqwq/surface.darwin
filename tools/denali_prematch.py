"""Offline S136/S137 sibling. Stop after the zalloc call and before StartIOKitMatching."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import denali_hint_walk as narrow
import denali_text_hint_tcg as wide
from denali_protection import PROFILE, execute, field, layout, members, one, src
from r0 import require, sha
from sources import ROOT, check

PARENTS = (wide.FIELD, narrow.TWINS[0])
ORIGINS = (layout.FIELDS[0], layout.WINDOWS[0])
LINKS = ('b1e9bb33fcc5d0bc5374068bb766fe30f19aa43e6d3b956b0ac8412a8ae92daf',
         '00e953a8034fc867dcef0fdb23aebdbf43fe5b822f8f907878d2138dee6a4716')
UNITS = ('startup', 'arm_init', 'return', 'pe_init')
PE = field.OBJ/'pexpert/DEVELOPMENT'
PE_SOURCE = field.TREE/'.cache/xnu-work/pexpert/arm/pe_init.c'
HEADER = ROOT/'probe/denali_prematch.h'
PINS = {PE/'pe_init.o.json': '7d198e460317862456daa22d4362cd46ed0ee6f4e7008ba6962717b52866a3cc',
        PE/'pe_init.o': 'f320bbc6c67ab2b92ee82d25ecde9a390e4bc148e1e58e6fec4de2ca1f70339b',
        PE_SOURCE: 'dbd806a1c6dc82ccbbcd2238c1376a9aaf46c016eae1a1260b1a253dfe606565',
        HEADER: '638258a2cfab647f26b46af84843f5f5959248f49cd3de0aa11102e7f49167c6'}
ORDER = (46, 47, 48, *range(126, 136), 49, 136, 137)


def files(virt):
    require(type(virt) is bool and all(sha(p) == h for p, h in PINS.items()), 'other PE inputs')
    folder = ORIGINS[virt]/PROFILE
    entries = {f: text for f, text in src.files(virt).items() if f.endswith(('.inc', '.h')) or
               f in ('startup.c', 'arm_init.c')}
    require(all((folder/k).read_text() == text for k, text in entries.items()), 'source drift')
    entries['denali_interval.h'] = HEADER.read_text()
    if not virt:
        entries['arm_init.c'] = one(entries['arm_init.c'], '(!sample && step > 135)', '(!sample && step > 137)')
    boot = entries['startup.c']
    require(boot.count('if (step == 49)') == 2 and boot.count('denali_startup_mark(49);') == 1,
            'need both terminal paths and the original S049 observation')
    boot = boot.replace('if (step == 49)', 'if (step == 137)')
    entries['startup.c'] = one(boot, '\tPE_lockdown_iokit();', '\tdenali_startup_mark(136);\n\tPE_lockdown_iokit();')
    pe = one(PE_SOURCE.read_text(), 'void\nPE_lockdown_iokit(void)',
             'extern void denali_startup_mark(unsigned);\n\nvoid\nPE_lockdown_iokit(void)')
    # Keep all original security and POST calls. The marker contains unconditional
    # terminal loops for 137 on success, refusal, and restoration failure.
    entries['pe_init.c'] = one(pe, '\tzalloc_iokit_lockdown();\n\tStartIOKitMatching();',
                               '\tzalloc_iokit_lockdown();\n\tdenali_startup_mark(137);\n\tStartIOKitMatching();')
    return entries


def original(virt, name):
    require(name in UNITS, 'other translation unit')
    return (PE if name == 'pe_init' else ORIGINS[virt]/PROFILE)/(name+'.o')


def recipe(virt, name, dest):
    old = original(virt, name)
    if name == 'pe_init':
        rec = json.loads((PE/'pe_init.o.json').read_text().strip().removesuffix(','))
        prefix = '/private/tmp/denali-xsn4s0os/out/tree/'
        def expand(a):
            return a.replace(prefix, str(field.TREE)+'/')
        args = [expand(a) for a in rec['arguments']]
        require(expand(rec['directory']) == str(PE) and expand(rec['file']) == str(PE_SOURCE) and
                args[2:5] == [str(PE_SOURCE), '-o', old.name], 'wrong PE build command')
        source = dest/'pe_init.c'
    else:
        source = dest/src.unit(name)
        args = json.loads(old.with_suffix('.argv.json').read_bytes())
        expected = src.recipe(name)
        require(expected.pop() == f'-ffile-prefix-map={src.BASE}=/denali/counts', 'other debug prefix')
        expected[2:5] = [str(old.parent/source.name), '-o', str(old)]
        if virt and name == 'arm_init':
            expected.append('-DDENALI_COUNTS_WINDOW_TCG=1')
        expected.append(f'-ffile-prefix-map={old.parent}=/denali/interval')
        require(args == expected, 'different interval recipe')
        args.pop()
    args[2:5] = [str(source), '-o', str(dest/old.name)]
    args.append(f'-ffile-prefix-map={dest}=/denali/prematch')
    require(not any(a.startswith('-M') or '/private/tmp/' in a for a in args) and
            args.count('-o') == 1 and args.count('-c') == 1, 'other compiler outputs')
    return args


def changes(virt, dest):
    parent = PARENTS[virt]/PROFILE
    rows = (parent/'link.filelist').read_text().splitlines()
    require(len(rows) == 1090 and members(rows) == (narrow.MEMBERS if virt else wide.MEMBERS) and
            sha(parent/'link.argv.json') == LINKS[virt] and sha(layout.fileset(PARENTS[virt])) ==
            (narrow.IMAGE if virt else wide.IMAGE), 'different parent')
    for name in UNITS:
        old = original(virt, name)
        require(rows.count(str(old)) == 1, 'ambiguous link input')
        rows[rows.index(str(old))] = str(dest/old.name)
    return rows


def build(virt):
    require(type(virt) is bool and os.geteuid() and shutil.disk_usage(ROOT).free > (12 << 30)+(520 << 20),
            'non-root and sufficient private build space required')
    sources = files(virt)
    mode = 'window' if virt else 'field'
    work = Path(tempfile.mkdtemp(prefix='prematch-'+mode+'-', dir=ROOT/'build'))
    print('work:', work.name, flush=True)
    dest = work/PROFILE
    dest.mkdir()
    (work/'tree').symlink_to(field.TREE, target_is_directory=True)
    rows = changes(virt, dest)
    env = dict(field.runtime.environment(), ZERO_AR_DATE='1')
    for k, value in sources.items():
        (dest/k).write_text(value)
    for name in UNITS:
        execute(dest, name, recipe(virt, name, dest), PE if name == 'pe_init' else field.OBJ/'osfmk/DEVELOPMENT', env)
        os.utime(dest/(name+'.o'), (1577836800, 1577836800))
    (dest/'link.filelist').write_text('\n'.join(rows)+'\n')
    parent = PARENTS[virt]/PROFILE
    link = [a.replace(str(parent)+'/', str(dest)+'/') for a in json.loads((parent/'link.argv.json').read_bytes())]
    native = dest/'mach.development.bcm2837'
    require(link[link.index('-o')+1] == str(native) and str(dest/'link.filelist') in link and
            '-Wl,-map,'+str(dest/'mach.development.map') in link, 'not isolated link')
    execute(dest, 'link', link, field.TREE, env)
    seal = field.TREE/'scripts/seal-source-crypto-kernel.py'
    require(sha(seal) == sha(check('core')/'scripts'/seal.name), 'other sealer')
    subprocess.run([sys.executable, '-B', seal, native], cwd=field.TREE, env=env, check=True, timeout=120)
    field.collection.build(work, PROFILE, *field.collection.inputs(False))
    image = layout.fileset(work)
    report = json.loads(image.with_name('verified.json').read_bytes())
    require(sha(image) == report['sha256'] and sha(image) not in (wide.IMAGE, narrow.IMAGE) and
            sha(image.with_name('kernel.macho.trustcache')) == layout.STOCK and report['bytes'] == 0x8804000 and
            report['missing'] == report['branches'] == report['stubbed'] == 0 and report['members'] == 80 and
            report['text_delta'] == 0x4648000 and report['native_sha256'] == sha(native) and
            ('_denali_window_stop' in (dest/'mach.development.map').read_text(errors='replace')) == virt,
            'profile or layout drift')
    print(mode, report['entry'], sha(image), sha(native), sha(dest/'mach.development.map'), members(rows), flush=True)
    return work


if __name__ == '__main__':
    os.umask(0o077)
    require(len(sys.argv) == 1, 'offline only')
    narrow.qualify()
    wide.qualify()
    for mode in (True, False, True, False):
        build(mode)
