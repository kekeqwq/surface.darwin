"""Offline single-CPU return observer. Stop after load_static_trust_cache() and before lockdown."""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import denali_ec0_field as field
from apfs import substitute as one
from denali_method_live import BASE, PROFILE, REASON, verify
from r0 import require, sha
from sources import ROOT, check

SOURCES = {
    'OSKext': (field.OLD/'OSKext.cpp', '3f50f1b35325cfa7491da94967dcc2fd7d0d7d193917060e7c4bb66138f89f31',
               '6bf2e72c199a8fdde9c48b6988c31e9ce9551fc83195063ff16763c15880f36e'),
    'startup': (BASE/'startup.c', 'a2ac91baaf3414219c1df99f7eeab247e80427bf8f36223166370b69b9683134',
                '833c5dc0e83ba07ad76baf65d21a8914438e2644374ac79b5894d28653a436b9'),
    'arm_init': (REASON/'arm_init.c', '45f596a60b95893eda6cadcf117f9de97d2ce5e4f966085ca3a2e90551b3c34c',
                 '86a2072c707a5ebac87b3405b3912735c8947fc8e7a56e41131de62532aa09dc'),
}


def instrument(name, src):
    if name == 'OSKext':
        src = one(src, 'extern "C" void denali_dispatch_disarm(void);',
                  'extern "C" void denali_dispatch_disarm(unsigned result);')
        anchor = 'result = startfunc(kmod_info, kmodStartData);\n\t\t\tif (denali_observed) denali_dispatch_disarm();'
        return one(src, anchor, anchor.replace('disarm();', 'disarm((unsigned)result);'))
    include = '#include "denali_return.h"'
    if name == 'startup':
        anchor = '#include "denali_dispatch_fault.h"'
        src = one(src, anchor, anchor+'\n'+include)
        src = one(src, '\tdenali_vm_mark(args, step);',
                  '\tif (step >= 72 && step <= 87) denali_return_note(step);\n\tdenali_vm_mark(args, step);')
        require(src.count('denali_dispatch_disarm(void)') == 2, 'unexpected disarm declarations')
        src = src.replace('denali_dispatch_disarm(void)', 'denali_dispatch_disarm(unsigned result)')
        src = one(src, '        __atomic_fetch_or(&denali_field_phase, 8u, __ATOMIC_RELAXED);',
                  '        denali_return_save(result, 8u | __atomic_fetch_or(&denali_field_phase, 8u, __ATOMIC_RELAXED));')
        require(src.count('denali_startup_mark(46);') == 1 and
                'load_static_trust_cache();\n\tdenali_startup_mark(46);\n\n\tkernel_startup_initialize_upto(STARTUP_SUB_LOCKDOWN);'
                in src, 'wrong halt boundary')
        return one(src, 'if (step == 111) { for (;;) __asm__ volatile("wfe"); }',
                   'if (step == 46) { for (;;) __asm__ volatile("wfe"); }')
    require(name == 'arm_init', 'unexpected unit')
    src = one(src, '#include "denali_ec0_field_display.h"', include)
    src = one(src, '(requested == 115 || requested == 111) && row == 11520',
              '(requested == 115 || requested == 111 || requested == 54 || requested == 59 || requested == 46) && row == 11520')
    site = '                if (mapped) {\n                    const struct denali_ec0_packet *record = requested == 115 &&'
    return one(src, site, '''                if (mapped && requested != 115) {
                    denali_return_draw((volatile unsigned *)(uintptr_t)label, requested,
                        __atomic_load_n(&denali_field_phase, __ATOMIC_RELAXED));
                } else if (mapped) {
                    const struct denali_ec0_packet *record = requested == 115 &&''')


def execute(work, name, args, cwd, env):
    (work/(name+'.argv.json')).write_text(json.dumps(args, indent=2))
    log = work/(name+'.log')
    with log.open('x') as stream:
        r = subprocess.run(args, env=env, cwd=cwd, timeout=150, stdout=stream, stderr=subprocess.STDOUT, check=False)
    require(not r.returncode, log.read_text()[-1600:])


def build():
    require(os.geteuid() and shutil.disk_usage(ROOT).free > 12 << 30, 'non-root and space required')
    os.umask(0o077)
    require(verify()['tags_without_crc'] == [1, 1, 0, 1] and
            sha(REASON/'link.argv.json') == 'a8eb5a343f2e903a0f30d18e0e6c3b7ccad1fbcda74bb74e9e65ac7a5707eaae',
            'unqualified predecessor')
    members = (REASON/'link.filelist').read_text().splitlines()
    digest = hashlib.sha256(b''.join(bytes.fromhex(sha(Path(p))) for p in members)).hexdigest()
    require(digest == '5e7aa9fb210630ddbacc53a1802ec8b1cf04b72906033350579f47f44dd4eca5', 'link member drift')
    work = Path(tempfile.mkdtemp(prefix='denali-return-', dir=ROOT/'build'))
    print(work, flush=True)
    dest = work/PROFILE
    dest.mkdir()
    (work/'tree').symlink_to(field.TREE, target_is_directory=True)
    env = dict(field.runtime.environment(), ZERO_AR_DATE='1')
    for item in ('denali_ec0_packet.h', 'denali_dispatch_fault.h', 'denali_ec0_field_display.h', 'denali_reason.h'):
        require(sha(REASON/item) == sha(ROOT/'probe'/item), 'old header changed')
        shutil.copyfile(REASON/item, dest/item)
    for item in ('denali_return.h', 'denali_return.inc'):
        shutil.copyfile(ROOT/'probe'/item, dest/item)
    for name, (src, pin, recipe_pin) in SOURCES.items():
        cpp = name == 'OSKext'
        cwd = field.OBJ/('libkern' if cpp else 'osfmk')/'DEVELOPMENT'
        old = src.with_suffix('.cpo' if cpp else '.o')
        recipe = cwd/'OSKext.cpo.json' if cpp else src.with_suffix('.argv.json')
        require(sha(src) == pin and sha(recipe) == recipe_pin and members.count(str(old)) == 1, 'wrong inputs: '+name)
        if cpp:
            rec = json.loads(recipe.read_text().replace(field.entry.OLD, str(field.OUT.parent)+'/').strip().rstrip(','))
            args = rec['arguments']
            require(Path(rec['directory']) == cwd and args[3:5] == ['-o', old.name], 'wrong loader recipe')
        else:
            args = json.loads(recipe.read_text())
            require(args[2:5] == [str(src), '-o', str(old)] and args[-1].startswith('-ffile-prefix-map='), 'wrong C recipe')
            args.pop()
        require(not any(a.startswith('-M') for a in args), 'dependency file output')
        args.append('-ffile-prefix-map='+str(dest)+'=/denali/return')
        derived = dest/src.name
        derived.write_text(instrument(name, src.read_text()))
        target = dest/old.name
        args[2:5] = [str(derived), '-o', str(target)]
        execute(dest, name, args, cwd, env)
        os.utime(target, (1577836800, 1577836800))
        members[members.index(str(old))] = str(target)
        if name == 'arm_init':
            target = dest/'return.o'
            args[2:5] = [str(dest/'denali_return.inc'), '-o', str(target)]
            execute(dest, 'return', args, cwd, env)
            os.utime(target, (1577836800, 1577836800))
            members.append(str(target))
    (dest/'link.filelist').write_text('\n'.join(members)+'\n')
    args = json.loads((REASON/'link.argv.json').read_text().replace(str(REASON)+'/', str(dest)+'/'))
    kernel = dest/'mach.development.bcm2837'
    require(args[args.index('-o')+1] == str(kernel) and str(dest/'link.filelist') in args and
            '-Wl,-map,'+str(dest/'mach.development.map') in args, 'non-private link')
    execute(dest, 'link', args, field.TREE, env)
    seal = field.TREE/'scripts/seal-source-crypto-kernel.py'
    require(sha(seal) == sha(check('core')/'scripts'/seal.name), 'sealer input drift')
    subprocess.run([sys.executable, '-B', seal, kernel], cwd=field.TREE, env=env, check=True, timeout=120)
    field.collection.build(work, PROFILE, *field.collection.inputs(False))
    out = work/(PROFILE+'-fileset')
    report = json.loads((out/'verified.json').read_bytes())
    print({k: report[k] for k in ('text_delta', 'base', 'entry', 'bytes', 'sha256')})
    require(sha(out/'kernel.macho.trustcache') == field.vm.span.CACHE and report['bytes'] == 0x8804000 and
            report['entry'] == '0xfffffff00bb97488', 'not split geometry; no deployment')
    return work


if __name__ == '__main__':
    require(len(sys.argv) == 1, 'fixed offline kernel only')
    build()
