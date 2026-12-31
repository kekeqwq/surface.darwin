"""A fixed two-boot TCG test. Add one receiver-only get to the preflight supervisor.

Keep the sender's original single-attempt check. The receiver may not use
that status channel as a write credential, report persistence, or reboot.
Only the synthetic md0 fixture binding changes on the kernel side.
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

import apfs
import virt_handoff_chain_io as control
import virt_preflight as trial
import virt_preflight_build as parent
from r0 import require, sha
from sources import ROOT
from virt_handoff_chain_io import WORK, c2, commit, guest, layout, old, rng, ticket
from virt_preflight_build import OBJ, OUT, PROBE, PROFILE

PREFIX = 'darwin-chain-'
INIT = ('1e03321c15386b74d7f5a6756a6303b7e0549a45e598a10384cb4bf164955f43',
        '15d13dc87d6ea10af49a063e11c06b67f591e188', guest.INIT)
SOURCE = '9942aa0f430ed32fd4ac55fdc08e032903588661ac2282969f451177f3150375'
OBJECT = 'c766284555ab65875382a896cca1e27c5562b1a613db25b24071ce4efc6b732c'
COPIES = (*parent.COPIED, 'virt_commit.cpp', 'virt_commit.o', 'kern_exec.o')
EDITS = (
    ('static void persist(const char *token)', 'static unsigned receiver;\nstatic void persist(const char *token)'),
    ('    (void)read_feedback(0);\n    int create = token != 0;',
     ('    if (receiver || feedback_result || restart_attempted) stop(140,-1);\n'
      '    int create = token != 0;\n    if (create) (void)read_feedback(0);\n    else receiver = 1;')),
    ('    finish_feedback();', '    if (create) finish_feedback();'),
    ('        persist(line+4);\n\n#ifdef DENALI_EL0_CYCLE',
     '        persist(line+4);\n    } else if (equals(line,"get")) {\n        persist(0);\n#ifdef DENALI_EL0_CYCLE'),
    ('    } else if (equals(line,"restart")) {', '    } else if (!receiver && equals(line,"restart")) {'),
    ('        repeat_feedback();', '        if (!receiver) repeat_feedback();'),
)


def private(work):
    require(work.parent == ROOT/'build' and work.name.startswith(PREFIX) and os.geteuid(), 'private chain build only')
    control.xnu.span.lease.private(work)


def source():
    original = trial.supervisor_source()
    body = original
    for old_text, new_text in EDITS:
        body = apfs.substitute(body, old_text, new_text)
    restored = body
    for old_text, new_text in reversed(EDITS):
        restored = apfs.substitute(restored, new_text, old_text)
    require(restored == original and body.count('restart_preflight();') == 1 and
            body.count('#include "virt_restart_preflight.inc"') == 1, 'preflight or receiver source drift')
    return body


def compile_init(work):
    private(work)
    require(not list(work.iterdir()) and sha(WORK/'entry.o') == trial.ENTRY and
            trial.program_pin(WORK/'job.macho', 'job') == guest.PROGRAMS['job'], 'different job or entry')
    for name in ('entry.o', 'job.macho'):
        shutil.copyfile(WORK/name, work/name)
    (work/'init_chain.c').write_text(source())

    def run(*args):
        subprocess.run(args, cwd=work, check=True, timeout=45, stdin=subprocess.DEVNULL)

    run('xcrun', 'clang', '-target', 'arm64-apple-macos15.0', '-ffreestanding', '-fno-builtin',
        '-fno-stack-protector', '-fno-asynchronous-unwind-tables', '-fno-unwind-tables', '-fno-common',
        '-mgeneral-regs-only', '-Os', '-Wall', '-Wextra', '-Werror', '-DDENALI_EL0_STORE', '-DDENALI_TCG_FEEDBACK=1',
        '-DDENALI_TCG_PREFLIGHT=1', '-iquote', PROBE, '-c', 'init_chain.c', '-o', 'init.o')
    run('xcrun', 'ld', '-arch', 'arm64', '-static', '-e', '_start', '-platform_version', 'macos', '15.0', '15.0',
        'entry.o', 'init.o', '-o', 'init.static')
    run('xcrun', 'vtool', '-set-build-version', 'macos', '15.0', '15.0', '-replace', '-output', 'init.macho', 'init.static')
    run('/usr/bin/codesign', '--force', '--sign', '-', '--pagesize', '4096', '--identifier',
        'org.denali.tcg.init', 'init.macho')
    return trial.program_pin(work/'init.macho', 'init')


def twins():
    old.reserve()
    control.inputs()
    with (tempfile.TemporaryDirectory(dir=ROOT/'build', prefix=PREFIX) as first,
          tempfile.TemporaryDirectory(dir=ROOT/'build', prefix=PREFIX) as second):
        a, b = Path(first), Path(second)
        pin = compile_init(a)
        require(compile_init(b) == pin and pin not in (trial.INIT, guest.CYCLE_INIT) and
                all((a/k).read_bytes() == (b/k).read_bytes() for k in
                    ('entry.o', 'init_chain.c', 'init.o', 'init.macho', 'job.macho')), 'supervisor builds differ')
        require(pin == INIT and sha(a/'init_chain.c') == SOURCE and sha(a/'init.o') == OBJECT, 'unexpected twin')
        return {'init': list(pin), 'source': SOURCE, 'object': OBJECT}


def programs(work):
    private(work)
    pcs = {}
    for role, pin in (guest.PROGRAMS | {'init': INIT}).items():
        path = work/(role+'.macho')
        require(trial.program_pin(path, role) == pin, 'wrong static program: '+role)
        nm = c2.run('xcrun', 'nm', '-n', path)
        for name in ('start', 'receipt'):
            pc, = re.findall(rf'^([0-9a-f]{{16}}) T _{name}$', nm, re.MULTILINE)
            pcs[role+'_'+name] = int(pc, 16)
    require(len(set(pcs.values())) == 4, 'aliased supervisor or job')
    return pcs


def qualify(work):
    private(work)
    src = layout.inputs()['pins']
    dest = work/PROFILE
    require(sha(work/'init.o') == OBJECT and sha(work/'init_chain.c') == SOURCE and
            (work/'init_chain.c').read_text() == source() and sha(work/'entry.o') == trial.ENTRY and
            all(sha(dest/name) == src[PROFILE+'/'+name] for name in COPIES) and
            commit.inputs(work) == commit.inputs(WORK) and
            (dest/'apfs_fixture.h').read_text() == apfs.header(work/apfs.PROFILE) and
            apfs.envelope(work/apfs.PROFILE)[c2.MD_SIZE:] == apfs.envelope(WORK/apfs.PROFILE)[c2.MD_SIZE:],
            'wrong preflight parent, RamBlock or seed')
    for folder, pins in (('firmware', rng.DRIVER), ('ticket', ticket.DRIVER)):
        for name, pin in pins.items():
            path = PROBE/name if name.endswith('.inc') else work/folder/name
            require(path.resolve() == path and sha(path) == pin, 'firmware or source drift')
    for role, (_, _, target) in guest.PROGRAMS.items():
        require(sha(work/'md0/root'/target.lstrip('/')) == sha(work/(role+'.macho')), 'different root program')
    paths = [k for k in src if k != 'init_preflight.c']+['init_chain.c', 'init.o']
    require(all((work/k).resolve() == work/k and (work/k).stat().st_nlink == 1 for k in paths), 'linked build input')
    pins = {k: sha(work/k) for k in paths}
    changed = sorted(k for k in src.keys() & pins.keys() if src[k] != pins[k])
    return {'source': sha(Path(__file__)), 'preflight_manifest': layout.MANIFEST, 'pins': pins,
            'pcs': programs(work), 'changed': changed, 'supervisor': list(INIT), 'efi_driver': ticket.DRIVER}


def build():
    old.reserve()
    require(shutil.disk_usage(ROOT).free > (12 << 30)+(480 << 20), 'need extra space for a new fileset')
    baseline = layout.inputs()
    units = parent.parent()
    twins()
    old.reserve()
    work = Path(tempfile.mkdtemp(prefix=PREFIX, dir=ROOT/'build'))
    print('work:', work, flush=True)
    require(compile_init(work) == INIT, 'not the twin supervisor')
    programs(work)
    (work/'tree').symlink_to(OUT/'tree', target_is_directory=True)
    dest, fixture = work/PROFILE, work/apfs.PROFILE
    dest.mkdir()
    fixture.mkdir()
    guest.root_image(work, OUT/apfs.PROFILE, fixture)
    shutil.copyfile(fixture/'apfs_fixture.h', dest/'apfs_fixture.h')
    # Reuse even the actual controller object. Relink for the new fixture hash,
    # never change the envelope comparison or the original authentication path.
    for name in COPIES:
        require(sha(WORK/PROFILE/name) == baseline['pins'][PROFILE+'/'+name], 'parent object drift')
        shutil.copyfile(WORK/PROFILE/name, dest/name)
    for folder, pins in (('firmware', rng.DRIVER), ('ticket', ticket.DRIVER)):
        (work/folder).mkdir()
        for name, pin in pins.items():
            if not name.endswith('.inc'):
                require(sha(WORK/folder/name) == pin, 'wrong EFI input')
                shutil.copyfile(WORK/folder/name, work/folder/name)
    old.reserve()
    replacements = [(OBJ/subdir/'DEVELOPMENT'/name, dest/name) for name, subdir in
                    (('vfs_syscalls.o', 'bsd'), ('pe_gen.o', 'pexpert'))]
    members = [*units[:2], dest/'virt_apfs.o', units[3], dest/'virt_commit.o']
    guest.link_variant(OUT, work, PROFILE, 'libDenaliVirtCommit.a', members, replacements=replacements)
    result = qualify(work)
    require(layout.inputs() == baseline, 'preflight changed')
    control.store(work/'chain.json', control.encoded(result))
    print('manifest:', sha(work/'chain.json'), flush=True)
    return work


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--build', action='store_true', help='create one private test fileset without launching a VM')
    args = parser.parse_args()
    os.umask(0o077)
    if args.build:
        build()
    else:
        print(json.dumps(twins(), sort_keys=True, indent=2))
