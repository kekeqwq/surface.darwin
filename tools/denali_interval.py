"""Build a private S048→S049 diagnostic or its separate narrow, diskless TCG sibling."""
import argparse
import binascii
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import denali_counts as counts
import denali_counts_layout as layout
import denali_counts_live as live
import denali_counts_window as window
from denali_counts import PROFILE, execute, field, one
from denali_request_photo import row
from r0 import require, sha
from sources import ROOT, check

LIVE = '3c984e85a737bec15f7f97c7994d2e08c788e720031e0689687f3d5bc2b32196'
BASE = window.FIELD
ORIGINAL = field.OLD
UNITS = ('startup', 'arm_init', 'arm_vm_init', 'machine_routines', 'return')
RECIPES = window.RECIPES | {
    'arm_vm_init': 'c1595b76a1cb95b5c5d4c83a20cf297a22617b26772cef21dd14c4f147bd655d',
    'machine_routines': 'e62d851147ca424a66ef99aee928f9f9a519e23b83a0154e1cb932615b928356',
    'return': 'ac24f2fdfd6afc25654989c421f1d15fc318442192bdbd4b1b20e3e12ed924c3',
}
STEPS = dict(enumerate((
    'S048 observer returned', 'mbuf_tag_init returned', 'bootstrap log completed',
    'arm_vm_prot_finalize entered', 'before PRELINK_TEXT protection',
    'before CPU stack allocation', 'exception stack replaced', 'before DATA_CONST protection',
    'arm_vm_prot_finalize returned', 'deferred release returned'), 126))
HEADERS = ('denali_ec0_packet.h', 'denali_dispatch_fault.h', 'denali_ec0_field_display.h',
           'denali_reason.h', 'denali_return.h', 'denali_counts.h')


def packet(first, result, last):
    """The existing D2 payload, with the actual additional stage inside the CRC."""
    require(all(type(n) is int and 0 <= n <= 0xffffffff for n in (first, result, last)), 'not a packet')
    header = last >> 16
    step, saved, phase = header & 255, (first >> 16) & 15, (header >> 8) & 15
    require(step in STEPS and first & 0xffc00000 == 0xd2800000 and header >> 12 == 15 and
            saved & 9 == 9 and saved & phase == saved and
            binascii.crc_hqx(struct.pack('<IIH', first, result, header), 65535) == last & 65535,
            'invalid interval packet')
    fixed, eng = (first >> 8) & 255, first & 255
    return {'step': step, 'phase_on_return': saved, 'phase': phase, 'result_u32': result,
            'init': bool(first & (1 << 20)), 'loaded': bool(first & (1 << 21)),
            'static': fixed if fixed != 255 else None, 'engineering': eng if eng != 255 else None}


def decode(sample, anchors, label):
    values = [row(sample, anchors, r) for r in (0, 2, 4)]
    require(values[0] == values[1] == values[2], 'inconsistent cells')
    words, tags = values[0]
    if (words[2] >> 16) & 255 not in STEPS:
        return counts.decode(sample, anchors, label)
    rec = packet(*words)
    require(tags == rec['phase'], 'different edge labels')
    return rec | {'words': words, 'kind': 'interval', 'label_matches': label == f'S{rec["step"]:03d}'}


def insert(src, anchor, step, *, before=False):
    mark = f'\tdenali_startup_mark({step});'
    return one(src, anchor, mark+'\n'+anchor if before else anchor+'\n'+mark)


def instrument(name, src):
    """Edit call boundaries only. No marks inside page-table updates or the stack handoff."""
    extern = 'extern void denali_startup_mark(unsigned);\n\n'
    if name == 'startup':
        src = insert(src, '\tdenali_startup_mark(48);', 126)
        src = insert(src, '\tmbuf_tag_init();', 127)
        src = insert(src, '\tkernel_bootstrap_log("machine_lockdown");', 128)
        # Preserve PAR within the original masked interval, before comparing the restored TTBR0.
        return one(src, '\tdenali_vm_mark(args, step);', r'''	uint64_t saved_par;
	__asm__ volatile("mrs %0, par_el1" : "=r"(saved_par) :: "memory");
	denali_vm_mark(args, step);
	__asm__ volatile("msr par_el1, %0\n\tisb" :: "r"(saved_par) : "memory");''')
    if name == 'machine_routines':
        decl = 'void\nmachine_lockdown(void)\n{'
        src = one(src, decl, extern+decl)
        src = insert(src, '\tarm_vm_prot_finalize(PE_state.bootArgs);', 134)
        return insert(src, '\tml_release_deferred_pages();', 135)
    if name == 'arm_vm_init':
        decl = 'void\narm_vm_prot_finalize(boot_args * args __unused)\n{'
        src = one(src, decl, extern+decl+'\n\tdenali_startup_mark(129);')
        src = insert(src, '\t/* tighten permissions on kext read only data and code */', 130, before=True)
        src = insert(src, '\tcpu_stack_alloc(&BootCpuData);', 131, before=True)
        src = insert(src, '\tarm64_replace_bootstack(&BootCpuData);', 132)
        return insert(src, '\tarm_vm_page_granular_RNX(segDATACONSTB, segSizeDATACONST, ARM64_GRANULE_ALLOW_BLOCK);',
                      133, before=True)
    if name == 'return':
        return one(src, 'if (step >= 46 && step <= 49)',
                   'if ((step >= 46 && step <= 49) || denali_interval_step(step))')
    if name == 'denali_counts.h':
        src = one(src, '#include "denali_ec0_field_display.h"',
                  '#include "denali_ec0_field_display.h"\n#include "denali_interval.h"')
        return one(src, 'step < 46 || step > 49 ||', '((step < 46 || step > 49) && !denali_interval_step(step)) ||')
    require(name == 'arm_init', 'not an interval unit')
    decl = 'extern uint8_t bootstrap_pagetables[];'
    src = one(src, decl, decl+'\n#include "denali_interval.h"')
    src = one(src, '\tconst unsigned requested = step;',
              '\tconst unsigned requested = step;\n\tconst bool interval = denali_interval_step(step);')
    # Lower bank only. Never use the high ordinal as a column, even transiently.
    src = one(src, 'if (step >= 118) step =', 'if (interval) step = 50;\n\telse if (step >= 118) step =')
    src = one(src, 'if (ok\n#ifdef DENALI_VM_SPLIT', '''if (ok && !sample && interval) {
		denali_interval_tile((volatile unsigned *)(uintptr_t)alias, (unsigned)(row/4), requested);
	} else if (ok
#ifdef DENALI_VM_SPLIT''')
    src = one(src, 'const bool error = requested >= 112;', 'const bool error = !interval && requested >= 112;')
    return one(src, 'if ((requested == 115 || requested == 111', 'if ((interval || requested == 115 || requested == 111')


def origin(name):
    return ORIGINAL if name in ('arm_vm_init', 'machine_routines') else BASE


def unit(name):
    return 'denali_return.inc' if name == 'return' else name+'.c'


def source(name, narrow):
    if name in HEADERS:
        require(sha(BASE/name) == sha(ROOT/'probe'/name), 'previous header drift')
        data = (BASE/name).read_text()
        return instrument(name, data) if name == 'denali_counts.h' else data
    if name in ('denali_interval.h', 'denali_counts_window.inc'):
        require(narrow or name == 'denali_interval.h', 'no window controls in field')
        return (ROOT/'probe'/name).read_text()
    require(name in UNITS and type(narrow) is bool, 'unexpected unit')
    src = (origin(name)/unit(name)).read_text()
    if narrow and name in ('startup', 'arm_init'):
        src = window.source(name)
    if name == 'arm_init':
        if narrow:
            src = one(src, '(step > 8 && (step < 46 || step > 49))',
                      '(step > 8 && (step < 46 || step > 49) && !denali_interval_step(step))')
            src = one(src, '&& requested >= 46 && requested <= 49) {',
                      '&& ((requested >= 46 && requested <= 49) || interval)) {')
        else:
            src = one(src, '(!sample && step > 125)', '(!sample && step > 135)')
    return instrument(name, src)


def recipe(name):
    f = origin(name)/(name+'.argv.json')
    require(sha(f) == RECIPES[name], 'changed recipe: '+name)
    return json.loads(f.read_bytes())


def inputs():
    rows = window.members()
    require(all(sha(ORIGINAL/k) == pin for k, pin in layout.SOURCES.items()) and
            sha(BASE/'denali_return.inc') == 'a7a7accfd5ba2621241b5b496208823db9c0755a6086b4ac969008d5b5181bc4' and
            all(rows.count(str(origin(k)/(k+'.o'))) == 1 for k in UNITS), 'changed interval sources')
    return rows


def qualify():
    doc = ROOT/'evidence/denali-cache-counts-live.json'
    require(sha(doc) == LIVE and json.loads(doc.read_bytes())['record'] == live.verify(), 'S048 not verified')
    return inputs()


def files(narrow):
    return {**{unit(n): source(n, narrow) for n in UNITS}, **{n: source(n, narrow) for n in HEADERS},
            'denali_interval.h': source('denali_interval.h', narrow),
            **({'denali_counts_window.inc': source('denali_counts_window.inc', narrow)} if narrow else {})}


def build(narrow):
    require(type(narrow) is bool and os.geteuid() and shutil.disk_usage(ROOT).free > 12 << 30, 'private build only')
    rows = inputs()
    sources = files(narrow)
    mode = 'window' if narrow else 'field'
    work = Path(tempfile.mkdtemp(prefix='interval-'+mode+'-', dir=ROOT/'build'))
    print('work:', work, flush=True)
    dest = work/PROFILE
    dest.mkdir()
    (work/'tree').symlink_to(field.TREE, target_is_directory=True)
    env = dict(field.runtime.environment(), ZERO_AR_DATE='1')
    for filename, src in sources.items():
        with (dest/filename).open('x') as f:
            f.write(src)
    for name in UNITS:
        args = recipe(name)
        old = origin(name)/(name+'.o')
        obj = dest/old.name
        require(args[2:5] == [str(origin(name)/unit(name)), '-o', str(old)] and
                not any(a.startswith('-M') for a in args), 'other compile unit')
        args[2:5] = [str(dest/unit(name)), '-o', str(obj)]
        if origin(name) == BASE:
            require(args.pop() == f'-ffile-prefix-map={BASE}=/denali/counts', 'debug path mapping drift')
        if narrow and name == 'arm_init':
            args.append('-DDENALI_COUNTS_WINDOW_TCG=1')
        args.append(f'-ffile-prefix-map={dest}=/denali/interval')
        execute(dest, name, args, field.OBJ/'osfmk/DEVELOPMENT', env)
        os.utime(obj, (1577836800, 1577836800))
        rows[rows.index(str(old))] = str(obj)
    (dest/'link.filelist').write_text('\n'.join(rows)+'\n')
    args = [a.replace(str(BASE.parent)+'/', str(work)+'/') for a in recipe('link')]
    kernel = dest/'mach.development.bcm2837'
    require(args[args.index('-o')+1] == str(kernel) and str(dest/'link.filelist') in args and
            '-Wl,-map,'+str(dest/'mach.development.map') in args, 'non-private link')
    execute(dest, 'link', args, field.TREE, env)
    seal = field.TREE/'scripts/seal-source-crypto-kernel.py'
    require(sha(seal) == sha(check('core')/'scripts'/seal.name), 'sealer drift')
    subprocess.run([sys.executable, '-B', seal, kernel], cwd=field.TREE, env=env, check=True, timeout=120)
    field.collection.build(work, PROFILE, *field.collection.inputs(False))
    out = work/(PROFILE+'-fileset')
    j = json.loads((out/'verified.json').read_bytes())
    require(j['sha256'] == sha(out/'kernel.macho') != layout.pins.IMAGE and
            sha(out/'kernel.macho.trustcache') == field.vm.span.CACHE and j['bytes'] == 0x8804000 and
            j['entry'] == '0xfffffff00bb97488' and j['text_delta'] == 0x4648000 and
            j['missing'] == j['stubbed'] == j['branches'] == 0 and
            ('_denali_window_stop' in (dest/'mach.development.map').read_text(errors='replace')) == narrow,
            'layout, trust input or profile drift')
    print(mode, j['sha256'], sha(kernel), hashlib.sha256(b''.join(bytes.fromhex(sha(Path(p))) for p in rows)).hexdigest())
    return work


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('mode', choices=('field', 'window', 'pair'))
    opts = parser.parse_args()
    os.umask(0o077)
    qualify()
    for narrow in ((False, True) if opts.mode == 'pair' else (opts.mode == 'window',)):
        build(narrow)
