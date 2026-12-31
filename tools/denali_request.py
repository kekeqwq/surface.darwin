"""Offline debugger request observation. Reuse the photographed kernel except debug.o and arm_init.o."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import denali_ec0_field as field
import denali_ec0_live as live
from apfs import substitute as one
from r0 import require, sha
from sources import ROOT

OLD = ROOT/'build/denali-ec0-field-xv5ea7mt'/field.PROFILE
DEBUG = field.TREE/'.cache/xnu-work/osfmk/kern/debug.c'
SOURCES = {'arm_init': (OLD/'arm_init.c', '25026276131b6b077ab606cbeeefdbb6e838b3b79734ecc2997d74a538a6cba8',
                        field.UNITS['arm_init']),
           'debug': (DEBUG, 'fd749f59d773dac9cb95f8183ff9dece13f2ae2888f5da6f2efd9197acc9e5b0',
                     'db77a97c3a3187288dac4d7301fa25bd6d3e1690f831a0a632da60e00f8998bb')}


def instrument(name, src):
    if name == 'debug':
        start = 'kern_return_t\nDebuggerTrapWithState(debugger_op db_op,'
        src = one(src, start, '#include "denali_debug_request.inc"\n\n'+start)
        return one(src, '\tTRAP_DEBUGGER;', '''\tdenali_request_observe(db_op, db_panic_caller,
            (unsigned long)__builtin_return_address(0), db_panic_str, db_message);
\tTRAP_DEBUGGER;''')
    require(name == 'arm_init', 'unexpected request unit')
    site = '__atomic_load_n(&denali_field_phase, __ATOMIC_RELAXED), record);'
    # The same display-only alias is still installed. Check all 90 upper
    # pages too. Do not redraw the S107 and E004 labels, x < 128.
    return one(src, site, site+'''
                    extern unsigned denali_request_ready;
                    extern struct denali_ec0_packet denali_request_packet;
                    if (record && record->instruction == 0xe7ffdeff &&
                        __atomic_load_n(&denali_request_ready, __ATOMIC_ACQUIRE) == 2) {
                        const uint64_t upper = label - 32*row;
                        for (uint64_t delta = 0; delta < row*32; delta += 4096) {
                            __asm__ volatile("at s1e1w, %1\\n\\tisb\\n\\tmrs %0, PAR_EL1" : "=r"(par) : "r"(upper+delta) : "memory");
                            if ((par & 1) || (par & 0x0000fffffffff000ULL) != fb+64*row+delta) {
                                mapped = false;
                                break;
                            }
                        }
                        if (mapped) denali_field_render((volatile unsigned *)(uintptr_t)upper, 2880,
                            __atomic_load_n(&denali_field_phase, __ATOMIC_RELAXED), &denali_request_packet);
                    }''')


def reason_source(name, src):
    if name == 'debug':
        key = '#include "denali_debug_request.inc"'
        src = one(src, key, key+'\n#include "denali_reason.h"\n_Static_assert(EARLY_PANIC_BUFLEN == 256, "buf");')
        early = '\t\tvsnprintf(buf, EARLY_PANIC_BUFLEN, db_panic_str, *db_panic_args);'
        src = one(src, early, early+'\n\t\tdenali_reason_early(db_op, db_panic_caller, db_panic_str, buf);')
        site = '\t\t\t_doprnt(debugger_panic_str, debugger_panic_args, consdebug_putc, 0);'
        require(src.count(site) == 2, 'unexpected panic print sites')
        return src.replace(site, '''\t\t\tdenali_reason_begin(debugger_panic_caller, debugger_panic_str);
\t\t\t_doprnt(debugger_panic_str, debugger_panic_args, denali_reason_putc, 0);
\t\t\tdenali_reason_end();''')
    require(name == 'arm_init', 'wrong reason unit')
    site = '#include "denali_ec0_field_display.h"'
    src = one(src, site, site+'\n#include "denali_reason.h"\nextern struct denali_reason denali_fragment;')
    site = 'if (mapped) denali_field_render((volatile unsigned *)(uintptr_t)upper, 2880,'
    return one(src, site, '''if (mapped && denali_fragment.sealed && denali_fragment.length)
                            denali_reason_draw((volatile unsigned *)(uintptr_t)upper, &denali_fragment);
                        else '''+site)


def build(*, reason=False):
    if reason:
        import denali_request_live
        require(denali_request_live.verify()['format'] == '%s', 'missing field evidence')
    require(os.geteuid() and shutil.disk_usage(ROOT).free > 12 << 30 and OLD.resolve() == OLD and
            live.verify()['symbol'] == '_DebuggerTrapWithState' and
            sha(OLD/'link.argv.json') == 'def29cd8a72c614a1276351eedb06cce24a39df11395f9732eec89a0cb8272aa' and
            sha(OLD/'link.filelist') == 'b6d986cd4a64d50eff686642a6a39155dae1538848ac5f4f6ace4164148394a8', 'wrong predecessor')
    members = (OLD/'link.filelist').read_text().splitlines()
    digest = field.hashlib.sha256(b''.join(bytes.fromhex(sha(Path(p))) for p in members)).hexdigest()
    require(digest == 'fff99fc10198bf509535d4d5d8dcc83d78d2bd098c2d39550885f7075a6fdafe', 'old member drift')
    os.umask(0o077)
    work = Path(tempfile.mkdtemp(prefix='denali-reason-' if reason else 'denali-request-', dir=ROOT/'build'))
    print(work, flush=True)
    dest = work/field.PROFILE
    dest.mkdir()
    (work/'tree').symlink_to(field.TREE, target_is_directory=True)
    env = dict(field.runtime.environment(), ZERO_AR_DATE='1')
    for name in ('denali_ec0_packet.h', 'denali_dispatch_fault.h', 'denali_ec0_field_display.h'):
        require(sha(OLD/name) == sha(ROOT/'probe'/name), 'changed packet')
        shutil.copyfile(OLD/name, dest/name)
    extra = ('denali_reason.h', 'denali_reason.inc') if reason else ()
    for name in ('denali_debug_request.h', 'denali_debug_request.inc', *extra):
        shutil.copyfile(ROOT/'probe'/name, dest/name)
    cwd = field.OBJ/'osfmk/DEVELOPMENT'
    for name, (src, pin, recipe_pin) in SOURCES.items():
        recipe = cwd/(name+'.o.json')
        require(sha(src) == pin and sha(recipe) == recipe_pin, 'changed kernel source or recipe')
        rec = json.loads(recipe.read_text().replace(field.entry.OLD, str(field.OUT.parent)+'/').strip().rstrip(','))
        cmd = rec['arguments']
        old = (cwd if name == 'debug' else OLD)/(name+'.o')
        require(Path(rec['directory']) == cwd and cmd[3:5] == ['-o', old.name] and members.count(str(old)) == 1 and
                not any(k.startswith('-M') for k in cmd), 'unexpected build record')
        derived = dest/src.name
        text = instrument(name, src.read_text())
        derived.write_text(reason_source(name, text) if reason else text)
        if reason:
            cmd.append('-DDENALI_FIELD_REASON=1')
        target = dest/old.name
        cmd[2:5] = [str(derived), '-o', str(target)]
        cmd += ['-DDENALI_FIELD_REQUEST=1', '-ffile-prefix-map='+str(dest)+'=/denali/request']
        (dest/(name+'.argv.json')).write_text(json.dumps(cmd, indent=2))
        with (dest/(name+'.log')).open('x') as log:
            r = subprocess.run(cmd, env=env, cwd=cwd, stdout=log, stderr=subprocess.STDOUT, timeout=90, check=False)
        require(not r.returncode, (dest/(name+'.log')).read_text()[-1200:])
        os.utime(target, (1577836800, 1577836800))
        members[members.index(str(old))] = str(target)
        if reason and name == 'debug':
            # Place the new observer after bootstrap text, preserving entry/pool coordinates.
            cmd[2:5] = [str(dest/'denali_reason.inc'), '-o', str(dest/'reason.o')]
            (dest/'reason.argv.json').write_text(json.dumps(cmd, indent=2))
            with (dest/'reason.log').open('x') as log:
                r = subprocess.run(cmd, env=env, cwd=cwd, stdout=log, stderr=subprocess.STDOUT, timeout=90, check=False)
            require(not r.returncode, (dest/'reason.log').read_text()[-1200:])
            os.utime(dest/'reason.o', (1577836800, 1577836800))
            members.append(str(dest/'reason.o'))
    (dest/'link.filelist').write_text('\n'.join(members)+'\n')
    cmd = json.loads((OLD/'link.argv.json').read_text().replace(str(OLD)+'/', str(dest)+'/'))
    kernel = dest/'mach.development.bcm2837'
    require(cmd[cmd.index('-o')+1] == str(kernel) and str(dest/'link.filelist') in cmd and
            '-Wl,-map,'+str(dest/'mach.development.map') in cmd, 'non-private link')
    (dest/'link.argv.json').write_text(json.dumps(cmd, indent=2))
    with (dest/'link.log').open('x') as log:
        r = subprocess.run(cmd, env=env, cwd=field.TREE, stdout=log, stderr=subprocess.STDOUT, timeout=150, check=False)
    require(not r.returncode, (dest/'link.log').read_text()[-1200:])
    seal = field.TREE/'scripts/seal-source-crypto-kernel.py'
    require(sha(seal) == sha(field.check('core')/'scripts'/seal.name), 'kernel integrity tool drift')
    subprocess.run([sys.executable, '-B', seal, kernel], cwd=field.TREE, env=env, check=True, timeout=120)
    field.collection.build(work, field.PROFILE, *field.collection.inputs(False))
    p = work/(field.PROFILE+'-fileset')
    report = json.loads((p/'verified.json').read_text())
    print({k: report[k] for k in ('text_delta', 'base', 'entry', 'bytes', 'sha256')})
    require(sha(p/'kernel.macho.trustcache') == field.vm.span.CACHE and report['bytes'] == 0x8804000 and
            report['entry'] == '0xfffffff00bb97488', 'not the expected split geometry; no deployment')
    return work


if __name__ == '__main__':
    require(sys.argv[1:] in ([], ['--reason']), 'fixed profiles only')
    build(reason=bool(sys.argv[1:]))
