"""S130 follow-up. Move one existing observation between the two RNX calls, outside both updates."""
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
import denali_interval_live as live
from denali_interval import PROFILE, execute, field, one
from r0 import require, sha
from sources import ROOT, check

LIVE = 'b196e884e80a667e7a928dc32c48495ce42c5799f9cbad203e02446ddc777aa6'
PARENTS = (layout.FIELDS[0], layout.WINDOWS[0])
LINKS = ('672a8c9c0b5d719bb09d4ee6510b76ae0c29fd7c091f11e1d4b547e4325e4796',
         'e7235d713eef0fed1bec3fffd383186fea532d98f2b49b8dba4b2a2dd0190daa')
PLK = '\tarm_vm_page_granular_RNX(segPLKDATACONSTB, segSizePLKDATACONST, ARM64_GRANULE_ALLOW_BLOCK);'
PRE = '\tarm_vm_page_granular_RNX(segPRELINKTEXTB, segSizePRELINKTEXT, ARM64_GRANULE_ALLOW_BLOCK);'
STACK = '\tcpu_stack_alloc(&BootCpuData);\n\tarm64_replace_bootstack(&BootCpuData);'
STEPS = src.STEPS | {131: 'PRELINK_TEXT returned, before PLK_DATA_CONST',
                     132: 'PLK_DATA_CONST returned, before CPU stack allocation'}


def verify_live():
    doc = ROOT/'evidence/denali-lock-interval-live.json'
    require(sha(doc) == LIVE and json.loads(doc.read_bytes()) == live.verify(), 'different S130 record')


def source(original):
    before = PRE+'\n'+PLK+'\n\n\tdenali_startup_mark(131);\n'+STACK+'\n\tdenali_startup_mark(132);'
    after = PRE+'\n\tdenali_startup_mark(131);\n'+PLK+'\n\n\tdenali_startup_mark(132);\n'+STACK
    return one(original, before, after)


def members(rows):
    return hashlib.sha256(b''.join(bytes.fromhex(sha(Path(p))) for p in rows)).hexdigest()


def build(narrow):
    require(type(narrow) is bool and os.geteuid() and shutil.disk_usage(ROOT).free > (12 << 30)+(520 << 20),
            'private build space')
    parent = PARENTS[narrow]/PROFILE
    old = parent/'arm_vm_init.o'
    rows = (parent/'link.filelist').read_text().splitlines()
    original = src.source('arm_vm_init', narrow)
    require((parent/'arm_vm_init.c').read_text() == original and len(rows) == 1090 and rows.count(str(old)) == 1
            and members(rows) == layout.MEMBERS[narrow] and sha(parent/'link.argv.json') == LINKS[narrow],
            'different parent source, members or link')
    mode = 'window' if narrow else 'field'
    work = Path(tempfile.mkdtemp(prefix='protection-'+mode+'-', dir=ROOT/'build'))
    print('work:', work, flush=True)
    dest = work/PROFILE
    dest.mkdir()
    (work/'tree').symlink_to(field.TREE, target_is_directory=True)
    env = dict(field.runtime.environment(), ZERO_AR_DATE='1')
    (dest/'arm_vm_init.c').write_text(source(original))
    args = src.recipe('arm_vm_init')
    require(args[2:5] == [str(src.ORIGINAL/'arm_vm_init.c'), '-o', str(src.ORIGINAL/'arm_vm_init.o')] and
            not any(a.startswith('-M') for a in args), 'other compile recipe')
    obj = dest/old.name
    args[2:5] = [str(dest/'arm_vm_init.c'), '-o', str(obj)]
    args.append(f'-ffile-prefix-map={dest}=/denali/interval')
    execute(dest, 'arm_vm_init', args, field.OBJ/'osfmk/DEVELOPMENT', env)
    os.utime(obj, (1577836800, 1577836800))
    rows[rows.index(str(old))] = str(obj)
    (dest/'link.filelist').write_text('\n'.join(rows)+'\n')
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
    require(sha(image) == report['sha256'] and sha(image) not in (layout.WIN_IMAGE, layout.pins.IMAGE) and
            sha(image.with_name('kernel.macho.trustcache')) == layout.STOCK and report['bytes'] == 0x8804000 and
            report['missing'] == report['branches'] == report['stubbed'] == 0 and report['members'] == 80 and
            report['entry'] == '0xfffffff00bb97488' and report['text_delta'] == 0x4648000 and
            report['native_sha256'] == sha(native), 'profile or layout drift')
    print(mode, sha(image), sha(native), sha(obj), sha(dest/'mach.development.map'), members(rows), flush=True)
    return work


if __name__ == '__main__':
    os.umask(0o077)
    require(len(sys.argv) == 1, 'fixed offline twins only')
    verify_live()
    layout.verify()
    for variant in (False, True, False, True):
        build(variant)
