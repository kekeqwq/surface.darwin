"""Build a separate, single-attempt QEMU supervisor and failure-only ticket release.

No hardware/USB entry point and no selectable program, path, claim or boot arguments.
The original ticket, feedback and restart fixtures remain reproducible as-is.
"""
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

import apfs
import virt_feedback as fb
import virt_feedback_io as base
from r0 import require, sha
from sources import ROOT
from virt_feedback import PROBE, guest, ticket

PREFIX = 'darwin-preflight-'
HEADERS = {
    'virt_ticket_revoke.inc': '5bdc0121b0bea78af14b6f4ae275cd2d5b7243f93745b2c40a2151ad71acb128',
    'virt_restart_preflight.inc': '2fb2ced73e7198e285dc00c597df380d57c8c0cad2009bc8eb98e0fb40f3d0be',
    'virt_feedback_user.inc': '0114ae2aaee359a52ab5b0cef39d545918cb71cc43f285d9ee5bc19d698c0315',
    'virt_feedback.h': '74fc832e295384fb4e367831dde4f3ae1ca5f52f6f6bfe4682cc760daa7be415',
    'virt_feedback.inc': 'd0176162b21cb6fc8ed65da73bf0223347544ca62b46babb5947c50eb0895d0d',
}
ENTRY = 'd083271f626bd70f1854d7c5dc2fd07f9a13a5711f5aa7eb98156ab4c6667238'
INIT = ('fe72af16b29e5fefdfeeb4735ae87b34419ab9a85516bc6f78d8301f0f6ea706',
        '8d3bff807f68269bfe7bf29d055bf33bfcc4182e', guest.INIT)
USER_SOURCE = 'f2d25cbd4bc87bfd30ead3b301b9ee5a601ca5d2e37f9d8f116b4ad98d2a08ef'
CONTROLLER = '4568283a4e447ff99109e8878ff65b0a8bcd7b8cf2e70d8c9917a0c466624727'


def private(work):
    require(os.geteuid() and work.resolve() == work and work.parent == ROOT/'build' and work.is_dir() and
            work.name.startswith(PREFIX) and work.stat().st_uid == os.geteuid() and work.stat().st_mode & 511 == 0o700,
            'private preflight build only')


def supervisor_source():
    require(all(sha(PROBE/k) == v for k, v in HEADERS.items()), 'preflight input drift')
    body = fb.source()
    require(apfs.hash_bytes(body.encode()) == 'eaec15484539edf9870dc0990251e5287c718d7f331f505585eba8efb44dd880',
            'not the pinned feedback supervisor')
    marker = '#include "virt_feedback_user.inc"'
    body = apfs.substitute(body, marker, marker+'\n#include "virt_restart_preflight.inc"')
    marker = '    } else if (equals(line,"ticks")) {'
    body = apfs.substitute(body, marker, '    } else if (equals(line,"restart")) {\n        restart_preflight();\n'+marker)
    require(apfs.hash_bytes(body.encode()) == USER_SOURCE, 'unexpected preflight supervisor source')
    return body


def controller_source(text):
    require(apfs.hash_bytes(text.encode()) == ticket.GENERATED['virt_commit.cpp'] and
            all(sha(PROBE/k) == v for k, v in ticket.PROBES.items()), 'not the original ticket controller')
    marker = '#include "virt_ticket_kernel.inc"'
    text = apfs.substitute(text, marker, marker+'\n#include "virt_ticket_revoke.inc"')
    marker = '    denali_commit_event(3, unsigned(ctrl.writes), unsigned(ctrl.flushes), stopped);'
    text = apfs.substitute(text, marker, '    if (failed) ticketRevoke(stopped);\n'+marker)
    require(apfs.hash_bytes(text.encode()) == CONTROLLER and
            sha(PROBE/'virt_ticket_revoke.inc') == HEADERS['virt_ticket_revoke.inc'], 'unexpected release hook')
    return text


def program_pin(path, role):
    require(role in ('init', 'job') and path.resolve() == path and path.is_file() and path.stat().st_nlink == 1,
            'unexpected program')
    subprocess.run(['/usr/bin/codesign', '--verify', '--strict', path], check=True, timeout=15)
    info = subprocess.check_output(['/usr/bin/codesign', '-d', '--verbose=4', path], text=True,
                                   stderr=subprocess.STDOUT, timeout=15).splitlines()
    require({'Signature=adhoc', 'Identifier=org.denali.tcg.'+role, 'Hash choices=sha256', 'Page size=4096'} <= set(info),
            'unexpected program identity')
    cdhash, = [x[7:] for x in info if x.startswith('CDHash=')]
    require(re.fullmatch('[a-f0-9]{40}', cdhash), 'unexpected cdhash')
    return sha(path), cdhash, guest.PROGRAMS[role][2]


def compile_supervisor(work):
    private(work)
    require(not list(work.iterdir()) and sha(base.WORK/'entry.o') == ENTRY and
            program_pin(base.WORK/'job.macho', 'job') == guest.PROGRAMS['job'], 'unexpected entry stub or helper')
    for f in ('entry.o', 'job.macho'):
        shutil.copyfile(base.WORK/f, work/f)
    (work/'init_preflight.c').write_text(supervisor_source())

    def run(*args):
        subprocess.run(args, cwd=work, check=True, timeout=45, stdin=subprocess.DEVNULL)

    run('xcrun', 'clang', '-target', 'arm64-apple-macos15.0', '-ffreestanding', '-fno-builtin',
        '-fno-stack-protector', '-fno-asynchronous-unwind-tables', '-fno-unwind-tables', '-fno-common',
        '-mgeneral-regs-only', '-Os', '-Wall', '-Wextra', '-Werror', '-DDENALI_EL0_STORE', '-DDENALI_TCG_FEEDBACK=1',
        '-DDENALI_TCG_PREFLIGHT=1', '-iquote', PROBE, '-c', 'init_preflight.c', '-o', 'init.o')
    run('xcrun', 'ld', '-arch', 'arm64', '-static', '-e', '_start', '-platform_version', 'macos', '15.0', '15.0',
        'entry.o', 'init.o', '-o', 'init.static')
    run('xcrun', 'vtool', '-set-build-version', 'macos', '15.0', '15.0', '-replace', '-output', 'init.macho', 'init.static')
    run('/usr/bin/codesign', '--force', '--sign', '-', '--pagesize', '4096', '--identifier',
        'org.denali.tcg.init', 'init.macho')
    return program_pin(work/'init.macho', 'init')


def twins():
    base.old.reserve()
    os.umask(0o077)
    with (tempfile.TemporaryDirectory(prefix=PREFIX, dir=ROOT/'build') as first,
          tempfile.TemporaryDirectory(prefix=PREFIX, dir=ROOT/'build') as second):
        a, b = Path(first), Path(second)
        pin = compile_supervisor(a)
        require(compile_supervisor(b) == pin == INIT and pin != fb.INIT and pin != guest.CYCLE_INIT and
                all(sha(a/k) == sha(b/k) for k in ('entry.o', 'init_preflight.c', 'init.o', 'init.macho', 'job.macho')),
                'nonreproducible or old supervisor')
        return pin, sha(a/'init_preflight.c')
