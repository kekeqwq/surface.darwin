"""Isolated TCG preflight build; never edits the qualified feedback or ticket builds."""
import json
import os
import re
import shutil
import tempfile
from pathlib import Path

import apfs
import virt_preflight as trial
from r0 import require, sha
from sources import ROOT
from virt_preflight import PROBE, base, fb, guest, ticket

OUT = fb.OUT
PROFILE = base.store.PROFILE
PARENT = base.WORK/PROFILE
OBJ = OUT/'tree'/guest.virt_console.OBJ
CONTROLLER_ARGV = '0313bc26d7816c6e4217fee82e60e37d97aabc378c82ed84e5a8b5a2712067bc'
COPIED = {
    'bsd_init.o': base.store.PINS['bsd_init.o'],
    'pe_gen.o': 'ca7fb0ea410d0b0ce38d82ef9abb34a574da76957d303fae4297f9244ae74104',
    'vfs_syscalls.o': 'd2c6148c2b3b62ad97433d8211522808b099fde79d95b1aa175df029dabe62d0',
    'vfs_syscalls.c': base.old.PINS['virt-commit/vfs_syscalls.c'],
    'start_data_disk.inc': 'bb8a0713ab23ff3b053e2097f5e7ed9783b944be9958c412cc92fc9ed80a42ba',
    'sp11_power_core.h': 'b1869c76674e570eb80899f669817fafc5735d86763de9a6fc5cb748d656cee4',
    'virt_power.inc': '494140ecdc0b7d6b1067cce16e80823dc542750e7c22bb75b25510c1e359972a',
    **{k: h for k, h in ticket.GENERATED.items() if k not in ('virt_commit.cpp', 'virt_power.inc')},
    **{k: trial.HEADERS[k] for k in ('virt_feedback.inc', 'virt_feedback.h')},
}


def parent():
    base.inputs()
    require(all(sha(PARENT/k) == h for k, h in COPIED.items()) and (PARENT/'virt_power.inc').read_text() == fb.power(),
            'feedback source, VFS, or shutdown callback changed')
    for k, h in (base.store.PINS | {'virt_commit.o.argv.json': CONTROLLER_ARGV}).items():
        require(sha(OUT/PROFILE/k) == h, 'wrong original build input: '+k)
    require(all(sha(PROBE/k) == h for k, h in trial.HEADERS.items()) and
            all((PARENT/k).read_text() == v for k, v in base.commit.generated(OUT).items()), 'wrong store inputs')
    units = base.commit.members(OUT)
    require(tuple(sha(p) for p in units[:2]) == guest.LATE and sha(units[3]) ==
            '3ca614be881438da7f2e0724911dd3fac302e0fa69de45f18932c399289c4a9f', 'wrong RamBlock or NVMe core')
    return units


def relocate(work, name):
    trial.private(work)
    require(name in ('virt_commit', 'kern_exec'), 'unexpected compilation unit')
    source = OUT/PROFILE/(name+'.o.argv.json')
    pin = CONTROLLER_ARGV if name == 'virt_commit' else base.store.PINS[source.name]
    require(sha(source) == pin, 'changed compilation recipe')
    dest = work/PROFILE
    cmd = json.loads(source.read_text().replace('/private/tmp/denali-xsn4s0os/out/', str(OUT)+'/').replace(
        str(OUT/PROFILE), str(dest)))
    require(cmd.count('-o') == 1 and cmd[cmd.index('-o')+1] == str(dest/(name+'.o')) and
            '-DDENALI_TCG_COMMIT=1' in cmd and '-DDENALI_TCG_APFS=1' in cmd and str(dest) in cmd, 'unsafe output')
    if name == 'virt_commit':
        pos = cmd.index('-xc++')+1
        require(cmd[pos] == str(PROBE/'virt_commit.cpp') and cmd[cmd.index('-MF')+1] == str(dest/'virt_commit.d'),
                'unexpected storage recipe')
        cmd[pos] = str(dest/'virt_commit.cpp')
        cmd.extend(['-DDENALI_TCG_TICKET=1', '-DDENALI_TCG_REVOKE=1'])
    else:
        require(cmd[2] == str(dest/'kern_exec.c') and not any(x.startswith('-M') for x in cmd), 'unexpected exec recipe')
    return cmd


def programs(work):
    trial.private(work)
    pcs = {}
    for role, pin in (guest.PROGRAMS | {'init': trial.INIT}).items():
        path = work/(role+'.macho')
        require(trial.program_pin(path, role) == pin, 'wrong program: '+role)
        nm = base.c2.run('xcrun', 'nm', '-n', path)
        for name in ('start', 'receipt'):
            pc, = re.findall(rf'^([0-9a-f]{{16}}) T _{name}$', nm, re.MULTILINE)
            pcs[role+'_'+name] = int(pc, 16)
    require(len(set(pcs.values())) == 4, 'aliased EL0 PCs')
    return pcs


def qualify(work):
    trial.private(work)
    dest = work/PROFILE
    parent()
    require((work/'init_preflight.c').read_text() == trial.supervisor_source() and
            (dest/'virt_commit.cpp').read_text() == trial.controller_source((PARENT/'virt_commit.cpp').read_text()) and
            all(sha(dest/k) == pin for k, pin in COPIED.items()) and base.commit.inputs(work) == base.commit.inputs(OUT)
            and (dest/'apfs_fixture.h').read_text() == apfs.header(work/apfs.PROFILE), 'changed fixture')
    base.rng.check_driver(work)
    require(all(sha(work/'ticket'/k) == pin for k, pin in ticket.DRIVER.items() if not k.endswith('.inc')),
            'changed ticket EFI')
    paths = ['init_preflight.c', 'init.macho', 'job.macho', 'entry.o', 'md0/root/boot.id', 'virt-apfs/md0.hfs',
             'virt-commit-fileset/kernel.macho', 'virt-commit-fileset/verified.json', 'virt-commit-fileset/kernel.json',
             *[PROFILE+'/'+k for k in (*COPIED, 'virt_commit.cpp', 'virt_commit.o', 'virt_apfs.o', 'kern_exec.o',
                                        'mach.development.bcm2837', 'mach.development.map', 'apfs_fixture.h')]]
    require(all((work/k).resolve() == work/k and (work/k).stat().st_nlink == 1 for k in paths), 'linked build input')
    return {'feedback_manifest': base.PIN, 'pins': {k: sha(work/k) for k in paths}, 'pcs': programs(work),
            'headers': trial.HEADERS, 'driver': ticket.DRIVER}


def build():
    base.old.reserve()
    os.umask(0o077)
    units = parent()
    require(trial.twins() == (trial.INIT, trial.USER_SOURCE), 'different supervisor builds')
    base.old.reserve()
    work = Path(tempfile.mkdtemp(prefix=trial.PREFIX, dir=ROOT/'build'))
    print('work:', work, flush=True)
    require(trial.compile_supervisor(work) == trial.INIT, 'unrecognized supervisor')
    programs(work)
    (work/'tree').symlink_to(OUT/'tree', target_is_directory=True)
    dest, fixture = work/PROFILE, work/apfs.PROFILE
    dest.mkdir()
    fixture.mkdir()
    guest.root_image(work, OUT/apfs.PROFILE, fixture)
    shutil.copyfile(fixture/'apfs_fixture.h', dest/'apfs_fixture.h')
    for name in COPIED:
        shutil.copyfile(PARENT/name, dest/name)
    for folder, pins in (('firmware', base.rng.DRIVER), ('ticket', ticket.DRIVER)):
        (work/folder).mkdir()
        for name, pin in pins.items():
            if name.endswith('.inc'):
                require(sha(PROBE/name) == pin, 'changed EFI source')
                continue
            require(sha(base.WORK/folder/name) == pin, 'unexpected firmware')
            shutil.copyfile(base.WORK/folder/name, work/folder/name)
    (dest/'virt_commit.cpp').write_text(trial.controller_source((PARENT/'virt_commit.cpp').read_text()))
    for name, subdir in (('virt_commit', 'iokit'), ('kern_exec', 'bsd')):
        cmd = relocate(work, name)
        base.store.checked_run(cmd, OBJ/subdir/'DEVELOPMENT', dest/(name+'.log'), 90)
    base.old.reserve()
    replacements = [(OBJ/subdir/'DEVELOPMENT'/name, dest/name) for name, subdir in
                    (('vfs_syscalls.o', 'bsd'), ('pe_gen.o', 'pexpert'))]
    members = [*units[:2], dest/'virt_apfs.o', units[3], dest/'virt_commit.o']
    guest.link_variant(OUT, work, PROFILE, 'libDenaliVirtCommit.a', members, replacements=replacements)
    result = qualify(work)
    with (work/'preflight.json').open('x') as fp:
        json.dump(result, fp, sort_keys=True, indent=2)
    print('preflight manifest:', sha(work/'preflight.json'), flush=True)
    return work
