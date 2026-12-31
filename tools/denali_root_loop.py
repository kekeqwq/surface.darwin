"""Offline single-CPU experiment. Stop inside the root device before it can publish registerService."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import denali_prematch_tcg as base
from denali_prematch import PROFILE, execute, field, layout, members, one
from r0 import require, sha
from sources import ROOT, check

IO = field.OBJ/'iokit/DEVELOPMENT'
KERNEL = field.TREE/'.cache/xnu-work/iokit/Kernel'
SRC = KERNEL/'IOPlatformExpert.cpp'
OBJ = IO/'IOPlatformExpert.cpo'
RECIPE = IO/'IOPlatformExpert.cpo.json'
HEADER = ROOT/'probe/denali_root_loop.h'
OBSERVATION = ROOT/'evidence/denali-prematch-live.json'
PINS = {HEADER: 'd0b37d229ee389252ba30039b9ddd192e32b10eec62b1d66e398f5d621423bbb',
        SRC: '2dff047ecfb18cdedcdc6f9f97c8fa6f730e088176598865c586b91545f74a56',
        KERNEL/'IOKitKernelInternal.h': '0078b69c90b3d74903dfc67a8fa3de8654ba0a5a3e3a4fcaa6f96f3c605f9cd7',
        OBJ: 'a89a28df75897d6e8c835ac73b0bef11482f5dcc9b9ca8102e1a079f2d8dd508',
        RECIPE: '0e5ad715d9a4df54cd08947aeb3db837fb15c722ff437450f10f76c528baef52',
        KERNEL/'IOStartIOKit.cpp': '4d3be81524800bf3eb8e3058c98c2dd0524496907d11396d18f0b8094967dcfb',
        KERNEL/'IOWorkLoop.cpp': 'ed99ab95ab40bb3b26ffcc5f80fca331d21841c067c837f9a3493b6f79a5407f',
        OBSERVATION: '3eb05826a636fe2688b4d0b3a9906548e862ed24abdf908e2a85b969f7e19829'}
LINKS = ('9c42456c7b3290825f84e91b44ecc5c9bf9d28261e1848eec0c38c88a0b275d9',
         '75220d77dc7f361b524ab5769670025bf652ad0369fc35ada75ec6655659ae45')
PARENTS = (base.FIELD, base.WINDOW)
UNITS = ('startup', 'arm_init', 'return')
ROOT_METHOD = 'IOPlatformExpertDevice::startIOServiceMatching(void)'
ORIGINAL = '''bool
IOPlatformExpertDevice::startIOServiceMatching(void)
{
	workLoop = IOWorkLoop::workLoop();
	if (!workLoop) {
		return false;
	}

	registerService();

	return true;
}'''
# In this one diagnostic build, both outcomes stop before any registration.
# The original factory and its caller remain in place. No fake work loop or success return.
ROOT_STOP = '''extern "C" void denali_startup_mark(unsigned);

bool
IOPlatformExpertDevice::startIOServiceMatching(void)
{
	denali_startup_mark(138);
	workLoop = IOWorkLoop::workLoop();
	denali_startup_mark(workLoop ? 140 : 139);
	for (;;) { __asm__ volatile("wfe"); }
}'''


def files(virt):
    require(type(virt) is bool and all(sha(p) == h for p, h in PINS.items()), 'different root or S137 inputs')
    folder = PARENTS[virt]/PROFILE
    records = base.build.files(virt)
    require(all((folder/k).read_text() == v for k, v in records.items()), 'earlier source drift')
    records['denali_interval.h'] = HEADER.read_text()
    if not virt:
        records['arm_init.c'] = one(records['arm_init.c'], '(!sample && step > 137)', '(!sample && step > 140)')
    boot = records['startup.c']
    require(boot.count('if (step == 137)') == 2 and records['pe_init.c'].count('denali_startup_mark(137);') == 1,
            'unreviewed marker exits')
    records['startup.c'] = boot.replace('if (step == 137)', 'if (step == 139 || step == 140)')
    records[SRC.name] = one(SRC.read_text(), ORIGINAL, ROOT_STOP)
    return records


def recipe(virt, name, dest):
    if name == 'IOPlatformExpert':
        record = json.loads(RECIPE.read_text().strip().removesuffix(','))
        def expand(value):
            return value.replace('/private/tmp/denali-xsn4s0os/out/tree/', str(field.TREE)+'/')
        args = [expand(v) for v in record['arguments']]
        require(expand(record['directory']) == str(IO) and expand(record['file']) == str(SRC) and
                args[1:5] == ['-xc++', str(SRC), '-o', OBJ.name], 'other C++ inputs')
        args[2:5] = [str(dest/SRC.name), '-o', str(dest/OBJ.name)]
        # The isolated source copy still needs the original quoted include directory.
        args.extend(['-iquote', str(KERNEL)])
    else:
        require(name in UNITS, 'unexpected unit')
        parent = PARENTS[virt]/PROFILE
        require(base.build.recipe(virt, name, parent) == json.loads((parent/(name+'.argv.json')).read_bytes()),
                'different prior compile')
        args = base.build.recipe(virt, name, dest)
        require(args.pop() == f'-ffile-prefix-map={dest}=/denali/prematch', 'other debug prefix')
    args.append(f'-ffile-prefix-map={dest}=/denali/root-loop')
    require(args.count('-c') == args.count('-o') == 1 and not any(a.startswith('-M') or '/private/tmp/' in a
            for a in args), 'unisolated compiler outputs')
    return args


def changes(virt, dest):
    parent = PARENTS[virt]/PROFILE
    rows = (parent/'link.filelist').read_text().splitlines()
    require(len(rows) == 1090 and members(rows) == base.MEMBERS[virt] and
            sha(parent/'link.argv.json') == LINKS[virt] and sha(layout.fileset(PARENTS[virt])) ==
            (base.WIN_IMAGE if virt else base.IMAGE), 'other linked input')
    for old in (OBJ, *(parent/(name+'.o') for name in UNITS)):
        require(rows.count(str(old)) == 1, 'ambiguous input')
        rows[rows.index(str(old))] = str(dest/old.name)
    return rows


def build(virt):
    require(os.geteuid() and shutil.disk_usage(ROOT).free > (11 << 30)+(620 << 20), 'non-root and build space')
    data = files(virt)
    parent = PARENTS[virt]/PROFILE
    mode = 'window' if virt else 'field'
    work = Path(tempfile.mkdtemp(prefix='root-loop-'+mode+'-', dir=ROOT/'build'))
    print(mode, work, flush=True)
    dest = work/PROFILE
    dest.mkdir()
    (work/'tree').symlink_to(field.TREE, target_is_directory=True)
    rows = changes(virt, dest)
    env = dict(field.runtime.environment(), ZERO_AR_DATE='1')
    for k, value in data.items():
        (dest/k).write_text(value)
    for name in ('IOPlatformExpert', *UNITS):
        args = recipe(virt, name, dest)
        execute(dest, name, args, IO if name == 'IOPlatformExpert' else field.OBJ/'osfmk/DEVELOPMENT', env)
        os.utime(args[4], (1577836800, 1577836800))
    (dest/'link.filelist').write_text('\n'.join(rows)+'\n')
    link = [a.replace(str(parent)+'/', str(dest)+'/') for a in json.loads((parent/'link.argv.json').read_bytes())]
    native = dest/'mach.development.bcm2837'
    require(link[link.index('-o')+1] == str(native) and str(dest/'link.filelist') in link and
            '-Wl,-map,'+str(dest/'mach.development.map') in link, 'not isolated link')
    execute(dest, 'link', link, field.TREE, env)
    seal = field.TREE/'scripts/seal-source-crypto-kernel.py'
    require(sha(seal) == sha(check('core')/'scripts/seal-source-crypto-kernel.py'), 'other build tool')
    subprocess.run([sys.executable, '-B', seal, native], cwd=field.TREE, env=env, check=True, timeout=120)
    field.collection.build(work, PROFILE, *field.collection.inputs(False))
    image = layout.fileset(work)
    meta = json.loads(image.with_name('verified.json').read_bytes())
    require(sha(image) == meta['sha256'] and sha(image) not in (base.IMAGE, base.WIN_IMAGE) and
            sha(image.with_name('kernel.macho.trustcache')) == layout.STOCK and meta['bytes'] == 0x8804000 and
            meta['missing'] == meta['branches'] == meta['stubbed'] == 0 and meta['members'] == 80 and
            meta['text_delta'] == 0x4648000 and meta['native_sha256'] == sha(native) and
            ('_denali_window_stop' in (dest/'mach.development.map').read_text(errors='replace')) == virt,
            'profile drift')
    print(mode, meta['entry'], sha(image), sha(native), sha(dest/'mach.development.map'), members(rows), flush=True)
    return work


if __name__ == '__main__':
    os.umask(0o077)
    require(len(sys.argv) == 1, 'offline only')
    for mode in (True, False, True, False):
        build(mode)
