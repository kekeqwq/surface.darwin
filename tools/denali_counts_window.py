"""Narrow virt-only S049 guest. Same start, arm_vm_init and machine_routines objects as the field build."""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import denali_counts_tcg as tcg
from denali_counts import PROFILE, execute, field, one
from r0 import require, sha
from sources import ROOT, check

FIELD = tcg.FIELD/PROFILE
MEMBERS = '79973c6ac88a460b307bebaaf6391394397346c800b7fba09d9a34887ff94042'
RECIPES = {'arm_init': '0bec36ae7926103b3ea97729a25df741a80136b983af2a45f5fa37c8bb2b8251',
           'startup': '48b7c0556c0351e55a38d85e3a5656e6a6f13a9a260167deac41d8d33eca7653',
           'link': 'b0b667986e11a7f8b76756811e03c248604cabe5641a917ba9d7d9f4e8e1fd09'}


def source(name):
    src = (FIELD/(name+'.c')).read_text()
    if name == 'startup':
        require(src.count('0x880004000ULL') == 2, 'not the startup-thread guards')
        src = src.replace('0x880004000ULL', '0x48004000ULL')
        old = 'extern bool denali_vm_mark(const boot_args *, unsigned);'
        src = one(src, old, old+'''
void denali_window_stop(unsigned);
__attribute__((noinline,used)) void denali_window_stop(unsigned step)
{
    __asm__ volatile("" :: "r"(step) : "memory");
}''')
        return one(src, 'if (step == 49) { for (;;)', 'if (step == 49) { denali_window_stop(step); for (;;)')
    require(name == 'arm_init', 'not a window unit')
    # Never use the wide 2880-pixel renderer or late columns outside 800 pixels.
    inc = 'extern uint8_t bootstrap_pagetables[];'
    src = one(src, inc, inc+'\n#include "denali_counts_window.inc"')
    src = one(src, 'if ((!sample && step > 125) || (step >= 26 && args->physBase != 0x880004000ULL)) return false;',
              'if (args->physBase != 0x48004000 || (step > 8 && (step < 46 || step > 49))) return false;')
    src = one(src, 'if (args->physBase != 0x880004000ULL) {', 'if (args->physBase != 0x48004000) {')
    src = one(src, '== fb+64*row+bank;', '== fb+64*row+bank &&\n\t    (step < 46 || denali_window_query(step, root));')
    return one(src, 'if (ok && !sample && pa == 0x880004000ULL && requested >= 9) {',
               'if (ok && !sample && pa == 0x48004000 && requested >= 46 && requested <= 49) {')


def members():
    rows = (FIELD/'link.filelist').read_text().splitlines()
    require(hashlib.sha256(b''.join(bytes.fromhex(sha(Path(p))) for p in rows)).hexdigest() == MEMBERS and
            sha(FIELD/'arm_init.c') == '72bc8379a2b292b5b091ca1c3de480166cb91528b9831eca8fa46500758c42f2' and
            sha(FIELD/'startup.c') == 'a21fb1b9f51afb9d5d2c9afb71ca1adc919853f23611cfcbc313c2cfd974d4d8', 'field drift')
    return rows


def argv(name):
    path = FIELD/(name+'.argv.json')
    require(sha(path) == RECIPES[name], 'field recipe drift')
    return json.loads(path.read_bytes())


def build():
    tcg.qualify()
    rows = members()
    work = Path(tempfile.mkdtemp(prefix='counts-window-', dir=ROOT/'build'))
    print(work, flush=True)
    dest = work/PROFILE
    dest.mkdir()
    (work/'tree').symlink_to(field.TREE, target_is_directory=True)
    env = dict(field.runtime.environment(), ZERO_AR_DATE='1')
    shutil.copyfile(ROOT/'probe/denali_counts_window.inc', dest/'denali_counts_window.inc')
    for name in ('startup', 'arm_init'):
        args = argv(name)
        old, new = FIELD/(name+'.o'), dest/(name+'.o')
        src = dest/(name+'.c')
        src.write_text(source(name))
        require(args[2:5] == [str(old.with_suffix('.c')), '-o', str(old)] and rows.count(str(old)) == 1 and
                args[-1].startswith('-ffile-prefix-map=') and not any(a.startswith('-M') for a in args), 'compiler drift')
        args[2:5] = [str(src), '-o', str(new)]
        args[-1:] = ['-iquote', str(FIELD), '-DDENALI_COUNTS_WINDOW_TCG=1', f'-ffile-prefix-map={dest}=/denali/window']
        execute(dest, name, args, field.OBJ/'osfmk/DEVELOPMENT', env)
        os.utime(new, (1577836800, 1577836800))
        rows[rows.index(str(old))] = str(new)
    (dest/'link.filelist').write_text('\n'.join(rows)+'\n')
    args = [a.replace(str(tcg.FIELD)+'/', str(work)+'/') for a in argv('link')]
    kernel = dest/'mach.development.bcm2837'
    require(args[args.index('-o')+1] == str(kernel) and str(dest/'link.filelist') in args and
            '-Wl,-map,'+str(dest/'mach.development.map') in args, 'non-private link')
    execute(dest, 'link', args, field.TREE, env)
    seal = field.TREE/'scripts/seal-source-crypto-kernel.py'
    require(sha(seal) == sha(check('core')/'scripts'/seal.name), 'sealer drift')
    subprocess.run([sys.executable, '-B', seal, kernel], cwd=field.TREE, env=env, check=True, timeout=120)
    field.collection.build(work, PROFILE, *field.collection.inputs(False))
    out = work/(PROFILE+'-fileset')
    report = json.loads((out/'verified.json').read_bytes())
    require(sha(out/'kernel.macho.trustcache') == field.vm.span.CACHE and report['bytes'] == 0x8804000 and
            report['entry'] == '0xfffffff00bb97488' and report['sha256'] != tcg.FIELD_IMAGE,
            'not virt-only split geometry')
    for path in (out/'kernel.macho', kernel, dest/'startup.o', dest/'arm_init.o', dest/'denali_counts_window.inc'):
        print(path.name, sha(path))
    return work


if __name__ == '__main__':
    require(len(sys.argv) == 1 and os.geteuid() and shutil.disk_usage(ROOT).free > 12 << 30, 'private build only')
    os.umask(0o077)
    build()
