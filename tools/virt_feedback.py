"""Build a single, isolated read-only status channel in the disposable TCG ticket fixture."""
import json
import os
import re
import shutil
import struct
import subprocess
import tempfile
import uuid
from pathlib import Path

import apfs
import virt_ticket as ticket
from r0 import require, sha
from sources import ROOT
from virt_ticket import c2, commit, guest, store

PROBE = ROOT/'probe'
OUT = Path.home()/'.cache/surface.darwin/work/denali-xsn4s0os/out'
PREFIX = 'darwin-feedback-'
ORIGINAL = {
    'virt_init.c': '63b34c6e50347ca1680e521cd570e1af587d57e68c0444d1493d128f8ddd738f',
    'virt_persist.inc': '1a0040b267623a41c2c5a6334361571303188d144e62d0a7c22120bf32f5a931',
    'virt_user.S': 'c3116bc06d8b2696dce9ae087d651efca900307b854d17d770e50d63d33721a0',
}
INIT = ('024d8c6a54afcc8f34b0f45a96102814b6f575552a2d2a08884316e7af3ab8bf',
        '75323b589cb8be5f8da0c2dc2447ab51cb6c35da', guest.INIT)
STAGED = 'staged: 4096 bytes; persistence not yet confirmed'
STATUS = {'clean': 'store: readback verified; controller stopped', 'eio': 'store: I/O failure; persistence NOT confirmed'}


def private(work):
    require(os.geteuid() != 0 and work.resolve() == work and work.parent == ROOT/'build' and
            work.name.startswith(PREFIX) and work.is_dir() and work.stat().st_uid == os.geteuid() and
            work.stat().st_mode & 0o777 == 0o700, 'private feedback build only')


def source():
    for name, digest in ORIGINAL.items():
        require(sha(PROBE/name) == digest, 'baseline user source drift: '+name)
    init = (PROBE/'virt_init.c').read_text()
    body = (PROBE/'virt_persist.inc').read_text()
    edit = apfs.substitute
    body = edit(body, '    int create = token != 0;', '    (void)read_feedback(0);\n    int create = token != 0;')
    body = edit(body, 'saved: 4096 bytes, fsync and rename OK', STAGED)
    tail = '    say("scratch unmounted; md0 visible\\n");'
    body = edit(body, tail, tail+'\n    finish_feedback();')
    init = edit(init, '#include "virt_persist.inc"', '#include "virt_feedback_user.inc"\n'+body)
    init = edit(init, '    } else if (equals(line,"get")) {\n        persist(0);', '')
    return edit(init, '        say("completed sleeps: ");', '        repeat_feedback();\n        say("completed sleeps: ");')


def power():
    original = ticket.dispatch()
    require(apfs.hash_bytes(original.encode()) == ticket.GENERATED['virt_power.inc'], 'wrong power observer')
    marker = 'static unsigned cycle_phase, cycle_ready;'
    end = '        cycle_ready = 0;\n    }\n}'
    text = apfs.substitute(original, marker, '#include "virt_feedback.inc"\n'+marker)
    return apfs.substitute(text, end, end[:-1]+'    denali_feedback_observe(kind, a, b, c);\n}')


def install_observer(dest):
    private(dest.parent)
    require(dest.name == store.PROFILE and sha(dest/'virt_power.inc') == ticket.GENERATED['virt_power.inc'],
            'not the original generated power fixture')
    for name in ('virt_feedback.h', 'virt_feedback.inc'):
        shutil.copyfile(PROBE/name, dest/name)
    (dest/'virt_power.inc').write_text(power())


def compile_pair(work):
    """The job and entry stub come from the original pinned build. Only PID 1 changes."""
    private(work)
    def run(*args):
        subprocess.run(args, cwd=work, check=True, timeout=45)
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        base = Path(tmp)
        guest.programs(base, store=True, cycle=True)
        for name in ('job.macho', 'entry.o'):
            shutil.copyfile(base/name, work/name)
    (work/'init_feedback.c').write_text(source())
    run('xcrun', 'clang', '-target', 'arm64-apple-macos15.0', '-ffreestanding', '-fno-builtin',
        '-fno-stack-protector', '-fno-asynchronous-unwind-tables', '-fno-unwind-tables', '-fno-common',
        '-mgeneral-regs-only', '-Os', '-Wall', '-Wextra', '-Werror', '-DDENALI_EL0_STORE', '-DDENALI_TCG_FEEDBACK=1',
        '-iquote', PROBE, '-c', 'init_feedback.c', '-o', 'init.o')
    run('xcrun', 'ld', '-arch', 'arm64', '-static', '-e', '_start', '-platform_version', 'macos', '15.0', '15.0',
        'entry.o', 'init.o', '-o', 'init.static')
    run('xcrun', 'vtool', '-set-build-version', 'macos', '15.0', '15.0', '-replace', '-output', 'init.macho', 'init.static')
    run('/usr/bin/codesign', '--force', '--sign', '-', '--pagesize', '4096', '--identifier',
        'org.denali.tcg.init', 'init.macho')


def check_programs(work):
    private(work)
    pcs = {}
    for role, (digest, ident, _) in (guest.PROGRAMS | {'init': INIT}).items():
        p = work/(role+'.macho')
        require(p.resolve() == p and p.is_file() and p.stat().st_nlink == 1 and sha(p) == digest,
                'unexpected feedback program: '+role)
        subprocess.run(['/usr/bin/codesign', '--verify', '--strict', p], check=True, timeout=15)
        lines = subprocess.check_output(['/usr/bin/codesign', '-d', '--verbose=4', p],
                                        stderr=subprocess.STDOUT, text=True, timeout=15).splitlines()
        require({'CDHash='+ident, 'Signature=adhoc', 'Identifier=org.denali.tcg.'+role,
                 'Hash choices=sha256', 'Page size=4096'} <= set(lines), 'wrong signature')
        nm = c2.run('xcrun', 'nm', '-n', p)
        for name in ('start', 'receipt'):
            pc, = re.findall(rf'^([0-9a-f]{{16}}) T _{name}$', nm, re.MULTILINE)
            pcs[role+'_'+name] = int(pc, 16)
    require(len(set(pcs.values())) == 4, 'ambiguous EL0 PCs')
    return pcs


def programs(work):
    compile_pair(work)
    check_programs(work)


def bundle(stock):
    """Only two fixed instruments in module four. Never alter any original entry."""
    require(apfs.hash_bytes(stock) == guest.STOCK, 'unrecognized three-module input')
    pins = (INIT, guest.PROGRAMS['job'])
    body = b''.join(sorted(bytes.fromhex(ident)+bytes([2, 0, 0, 0]) for _, ident, _ in pins))
    identifier = uuid.uuid5(uuid.NAMESPACE_URL, 'org.denali.tcg:'+body.hex())
    module = struct.pack('<I16sI', 2, identifier.bytes, 2)+body
    offsets = struct.unpack_from('<3I', stock, 4)
    require(len(module) == 72 and body[:24] != body[24:], 'expected two programs')
    return struct.pack('<5I', 4, *(i+4 for i in offsets), len(stock)+4)+stock[16:]+module


def attach(tmp, report):
    guest.attach_console(tmp, report, stock=True, store=True, cycle=True)
    trust = tmp/guest.PAYLOAD/'kernel.macho.trustcache'
    require(report['guest_trust_sha256'] == guest.STOCK, 'unexpected input trust')
    trust.write_bytes(bundle(trust.read_bytes()))
    report['guest_trust_sha256'] = sha(trust)


def qualify(work):
    private(work)
    pcs = check_programs(work)
    dest = work/store.PROFILE
    require((work/'init_feedback.c').read_text() == source() and (dest/'virt_power.inc').read_text() == power() and
            all(sha(dest/p) == sha(PROBE/p) for p in ('virt_feedback.inc', 'virt_feedback.h')) and
            all(sha(dest/p) == h for p, h in ticket.GENERATED.items() if p != 'virt_power.inc') and
            sha(dest/'vfs_syscalls.c') == 'd3dd20beb248cb32dd78e14517f4908e31ff59d56827abd2ca7d396c9ef07003' and
            commit.inputs(work) == commit.inputs(OUT), 'VFS, controller, EFI or guest drift')
    for base, pins in ((PROBE, ticket.PROBES), (work/'ticket', ticket.DRIVER)):
        for name, digest in pins.items():
            path = PROBE/name if name.endswith('.inc') else base/name
            require(path.resolve() == path and sha(path) == digest, 'unexpected input: '+name)
    paths = ['init.macho', 'job.macho', 'init_feedback.c', 'md0/root/boot.id', 'virt-apfs/md0.hfs',
             'virt-commit-fileset/kernel.macho', 'virt-commit-fileset/verified.json',
             'virt-commit/mach.development.map', 'virt-commit/mach.development.bcm2837',
             'virt-commit/virt_power.inc', 'virt-commit/virt_feedback.inc', 'virt-commit/virt_feedback.h']
    require(all((work/p).resolve() == work/p for p in paths), 'linked feedback input')
    return {'pins': {p: sha(work/p) for p in paths}, 'pcs': pcs}


def build():
    import virt_detach_io
    virt_detach_io.reserve()
    os.umask(0o077)
    work = Path(tempfile.mkdtemp(prefix=PREFIX, dir=ROOT/'build'))
    print('work:', work, flush=True)
    store.build(OUT, work, cycle=True, rng=True, ticket=True, feedback=True)
    result = qualify(work)
    with (work/'feedback.json').open('x') as fp:
        json.dump(result, fp, sort_keys=True, indent=2)
    print('build manifest:', sha(work/'feedback.json'), flush=True)
    return work
