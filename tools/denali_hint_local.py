"""Private TCG-only comparator. Keep contiguous hints except on the nested kernel __TEXT mapping."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import denali_hint_usb as release
import denali_protection as build
import denali_protection_tcg as prior
from denali_protection import PROFILE, execute, field, layout, one, src
from r0 import require, sha
from sources import ROOT, check

BASE = prior.WINDOW
LINK = 'ec2dc965de21b50e3b8fa328305099615ff9a54c6a78e45e21c2fb62ca411595'
PREVIOUS = '8b8bc31addbce4663bb0d9bccb946c5d0052b06689960a19897fb212bbf04b58'
INITIAL = 'arm_vm_page_granular_RNX(segTEXTB, segSizeTEXT, ARM64_GRANULE_ALLOW_BLOCK | ARM64_GRANULE_ALLOW_HINT);'
LOCAL = 'arm_vm_page_granular_RNX(segTEXTB, segSizeTEXT, ARM64_GRANULE_ALLOW_BLOCK);'


def nested(outer, inner):
    start, length = outer['__PRELINK_TEXT']
    text, size = inner['__TEXT']
    require(start < text < text+size < start+length and
            (start, length, text, size) == (0x8000, 0xdb8000, 0x198000, 0x19c000),
            'only the measured fully contained test image is eligible')


def source():
    data = layout.fileset(BASE)
    require(sha(data) == prior.WIN_IMAGE and sha(BASE/PROFILE/'arm_vm_init.c') == PREVIOUS and
            sha(release.controls.EVIDENCE) == release.CONTROL, 'different baseline or controls')
    raw = data.read_bytes()
    nested(layout.segments(raw, 0, 12), layout.segments(raw, 0x198000, 2))
    original = (BASE/PROFILE/'arm_vm_init.c').read_text()
    require(original == build.source(src.source('arm_vm_init', True)), 'window-only source required')
    return one(original, INITIAL, LOCAL)


def compile_guest():
    require(os.geteuid() and shutil.disk_usage(ROOT).free > (12 << 30)+(520 << 20), 'private build space')
    parent = BASE/PROFILE
    old = parent/'arm_vm_init.o'
    rows = (parent/'link.filelist').read_text().splitlines()
    require(len(rows) == 1090 and rows.count(str(old)) == 1 and build.members(rows) == prior.MEMBERS[1] and
            sha(parent/'link.argv.json') == LINK, 'different parent members or link')
    work = Path(tempfile.mkdtemp(prefix='hint-local-tcg-', dir=ROOT/'build'))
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
    require(len(sys.argv) == 1, 'fixed narrow builds only')
    prior.qualify()
    for _ in range(2):
        compile_guest()
