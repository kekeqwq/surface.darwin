"""Build the diskless TCG EL1 publication fixture. No storage driver, EFI, XNU or board arguments."""
import hashlib
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path

import efi
import virt_handoff_cut_host as host
from denali_smp_virt import QEMU_SHA
from lease import firmware
from r0 import require, sha
from sources import ROOT
from virt_preflight_host import CORE, PROBE, SOURCES, apfs, ticket

PREFIX = 'handoff-el1-'
REF = ROOT/'evidence/darwin-handoff-cut-host.json'
REF_SHA = 'aca1fdfa0782a17fb965e60309beb93ee14661b942dc362b448b058cdc313962'
POWER = ('sp11_power_core.c', 'sp11_power_core.h')
FIXTURE = ('virt_handoff_el1.S', 'virt_handoff_el1.cpp')
TOOLS = {
    efi.CLANG/'clang': 'd26040310fde4b87231ead73919d9f26c9c79f47dfc3d8ac1213286a5abe7d01',
    efi.LLD/'ld.lld': '19962494e9792f94fb145628277da786b5cc9586ee0961fa6d4014e60a271029',
    efi.LLVM/'llvm-objdump': '28f58b30f1500ec33e337860ed6ac828ec18a0df34f564c75c5be7cd016fc69c',
    efi.LLVM/'llvm-nm': '36e06415f92162f6b8a104b9c167e4756cf252caa3ad2d2d4f2286091156ee31',
}
CASES = (*host.CASES[:31], 'inside_hvc_wrapper', 'reset', 'busy_tail', 'late_not_ready', 'request_only')
FLAGS = ['--target=aarch64-none-elf', '-ffreestanding', '-fno-stack-protector', '-mgeneral-regs-only', '-mstrict-align',
         '-O1', '-fno-inline', '-fno-optimize-sibling-calls', '-fno-unroll-loops', '-Wall', '-Wextra', '-Werror']
DEV = 'pci-testdev,addr=0x5,membar=4096,membar-backed=on'


def check_tools():
    require(os.geteuid() != 0 and all(sha(p) == digest for p, digest in TOOLS.items()), 'non-root and pinned LLVM required')
    qemu, _ = firmware()
    require(sha(qemu) == QEMU_SHA and ticket.DEVICE == DEV, 'unexpected QEMU or PCI RAM')
    return qemu


def private(path):
    require(os.geteuid() != 0 and path.resolve() == path and path.is_relative_to(ROOT/'build') and path != ROOT/'build'
            and path.relative_to(ROOT/'build').parts[0].startswith(PREFIX) and path.is_dir()
            and path.stat().st_mode & 0o777 == 0o700 and path.stat().st_uid == os.geteuid(), 'private EL1 folder required')


def directory():
    require(os.geteuid() != 0, 'non-root only')
    os.umask(0o077)
    path = Path(tempfile.mkdtemp(prefix=PREFIX, dir=ROOT/'build'))
    private(path)
    return path


def candidate():
    # The same deliberately synthetic value as the independent host control, no storage artifact.
    h = hashlib.sha256()
    for i in range(8194):
        h.update(bytes([0xa5 if i == 178 else 0])*4096)
    require(h.hexdigest() == 'd3e79804c2321f69e039b19121a714bc94cbf2c7ca9a73878df0fadef2fc7c92', 'wrong fixture')
    return h.digest()


def fragments():
    require(sha(REF) == REF_SHA, 'different host reference')
    prior = json.loads(REF.read_bytes())
    pins = {k: prior['sources'][k] for k in ('tools/virt_handoff_cut_host.py', 'probe/virt_ticket_kernel.inc',
                                             'probe/virt_ticket.h', 'probe/virt_power.inc')}
    require(all(sha(ROOT/k) == h for k, h in pins.items()) and all(sha(PROBE/k) == h for k, h in ticket.PROBES.items()),
            'unexpected publication input')
    source = host.instrument((PROBE/'virt_ticket_kernel.inc').read_text())
    require(apfs.hash_bytes(source.encode()) == prior['generated']['virt_ticket_kernel.inc'], 'changed FINISH boundaries')
    event = source[source.index('extern "C" __attribute__((used,noinline)) void denali_ticket_event'):source.index(
        'static void ticketReceipt')]
    check = source[source.index('static bool ticketCheck'):source.index('static bool ticketConsume')]
    finish = source[source.index('extern "C" int denali_ticket_finish'):]
    power = ticket.dispatch()
    require(apfs.hash_bytes(power.encode()) == ticket.GENERATED['virt_power.inc'], 'changed power path')
    body = power[power.index('static __attribute__((noinline)) int32_t'):power.index(
        'static __attribute__((noinline)) void\ncycle_install')]
    modified = apfs.substitute(body, '    (void)cycle_hvc(fid, 0);', '    boundary(30);\n    (void)cycle_hvc(fid, 0);')
    start = 'cycle_hvc(uint32_t fid, uint32_t arg)\n{'
    modified = apfs.substitute(modified, start, start+'\n    boundary(31);')
    require(re.sub(r'    boundary\(3[01]\);\n', '', modified) == body, 'non-reversible dispatch change')
    header = '''#include "sp11_power_core.h"
#include <stddef.h>
#define __unused __attribute__((unused))
#define kPEHaltCPU SP11_PE_HALT_CPU
#define kPERestartCPU SP11_PE_RESTART_CPU
extern unsigned cycle_ready, native_ram_block_failures;
extern void *denali_el0_scratch;
void boundary(unsigned);
'''
    out = {'finish.inc': event+check+finish, 'power.c': header+modified+'int dispatch_restart(void) { return cycle_action(1); }\n',
           'candidate.inc': 'static const uint8_t candidate[32] = {'+','.join(map(str, candidate()))+'};\n'}
    return pins, out


def run(folder, argv):
    private(folder)
    return subprocess.check_output(argv, cwd=folder, stdin=subprocess.DEVNULL, timeout=20)


def prepare(folder):
    private(folder)
    require(not list(folder.iterdir()), 'non-empty build folder')
    pins, generated = fragments()
    for name in POWER:
        k = 'drivers/power/'+name
        data = (CORE/k).read_bytes()
        require(apfs.hash_bytes(data) == SOURCES[k], 'different SP11 power source')
        (folder/name).write_bytes(data)
    for name in (*FIXTURE, 'virt_ticket.h'):
        data = (PROBE/name).read_bytes()
        if name in FIXTURE:
            pins['probe/'+name] = apfs.hash_bytes(data)
        require(apfs.hash_bytes(data) == pins['probe/'+name], 'changed input')
        (folder/name).write_bytes(data)
    for name, content in generated.items():
        (folder/name).write_text(content)
    cc = efi.CLANG/'clang'
    run(folder, [cc, *FLAGS, '-std=c11', '-c', 'power.c', POWER[0]])
    run(folder, [cc, *FLAGS, '-std=c++17', '-fno-exceptions', '-fno-rtti', '-DDENALI_TCG_TICKET=1',
                 '-DDENALI_HANDOFF_EL1=1', '-c', FIXTURE[1]])
    return {'sources': pins, 'generated': {k: sha(folder/k) for k in generated},
            'power': {k: sha(folder/k) for k in POWER}, 'objects': {p.name: sha(p) for p in folder.glob('*.o')}}


def index(case):
    return 32 if case == 'request_only' else CASES.index(case)


def link(folder, case):
    private(folder)
    i = index(case)
    elf = folder/f'arm-{i:02}.elf'
    obj = elf.with_suffix('.o')
    require(not elf.exists() and not obj.exists() and not elf.is_symlink() and not obj.is_symlink(), 'existing arm')
    run(folder, [efi.CLANG/'clang', '--target=aarch64-none-elf', '-DHANDOFF_EL1_INDEX='+str(i), '-c', FIXTURE[0],
                 '-o', obj.name])
    run(folder, [efi.LLD/'ld.lld', '-m', 'aarch64elf', '-Ttext=0x40080000', '-e', '_start', obj.name,
                 'virt_handoff_el1.o', 'power.o', 'sp11_power_core.o', '-o', elf.name])
    return elf
