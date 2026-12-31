"""Build two isolated field filesets using only the prior field build and its original trust inputs."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import denali_hint_live as live
import denali_hint_local as local
import denali_protection as build
import denali_protection_tcg as prior
from denali_protection import PROFILE, execute, field, layout, one, src
from r0 import require, sha
from sources import ROOT, check

BASE = prior.FIELD
LINK = '7052c81bbe2488fb7a08f0bdfd8989d991c8f69daa10ebb7e8082f62bd014891'
PREVIOUS = '8b8bc31addbce4663bb0d9bccb946c5d0052b06689960a19897fb212bbf04b58'
LIVE = '0bf2725aadaf0052b9371d239055b891ff14306caa69da27b752d9f700716f64'


def verified_frame():
    require(sha(live.OUTPUT) == LIVE and json.loads(live.OUTPUT.read_bytes()) == live.verify(),
            'not the S049 field receipt')


def source():
    image = layout.fileset(BASE)
    require(sha(image) == prior.IMAGE and sha(BASE/PROFILE/'arm_vm_init.c') == PREVIOUS,
            'different field source')
    data = image.read_bytes()
    local.nested(layout.segments(data, 0, 12), layout.segments(data, 0x198000, 2))
    original = (BASE/PROFILE/'arm_vm_init.c').read_text()
    require(original == build.source(src.source('arm_vm_init', False)) and
            original.count('ARM64_GRANULE_ALLOW_HINT') > 1, 'wrong field initializer')
    return one(original, local.INITIAL, local.LOCAL)


def compile_field():
    require(os.geteuid() and shutil.disk_usage(ROOT).free > (12 << 30)+(520 << 20), 'private build space')
    parent = BASE/PROFILE
    old = parent/'arm_vm_init.o'
    rows = (parent/'link.filelist').read_text().splitlines()
    require(len(rows) == 1090 and rows.count(str(old)) == 1 and build.members(rows) == prior.MEMBERS[0] and
            sha(parent/'link.argv.json') == LINK, 'different parent members or link')
    work = Path(tempfile.mkdtemp(prefix='text-hint-field-', dir=ROOT/'build'))
    print('work:', work.name, flush=True)
    dest = work/PROFILE
    dest.mkdir()
    (work/'tree').symlink_to(field.TREE, target_is_directory=True)
    env = dict(field.runtime.environment(), ZERO_AR_DATE='1')
    (dest/'arm_vm_init.c').write_text(source())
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
    require(sha(image) == report['sha256'] and sha(image) not in (prior.WIN_IMAGE, prior.IMAGE) and
            sha(image.with_name('kernel.macho.trustcache')) == layout.STOCK and report['bytes'] == 0x8804000 and
            report['missing'] == report['branches'] == report['stubbed'] == 0 and report['members'] == 80 and
            report['entry'] == '0xfffffff00bb97488' and report['text_delta'] == 0x4648000 and
            report['native_sha256'] == sha(native), 'profile or layout drift')
    print('local', sha(image), sha(native), sha(obj), sha(dest/'mach.development.map'), build.members(rows), flush=True)
    return work


if __name__ == '__main__':
    os.umask(0o077)
    require(len(sys.argv) == 1, 'fixed field builds only')
    verified_frame()
    prior.qualify()
    for _ in range(2):
        compile_field()
