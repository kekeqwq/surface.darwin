"""Fixed XNU FINISH → HVC interruption and matched request-only control on two fresh synthetic disks.

Default: stage and check inputs only. --collect creates a new private capture, never a qualification.
"""
import argparse
import contextlib
import json
import os
import re
import selectors
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import zlib
from pathlib import Path

import span_image as span
import virt_preflight_io as prior
from r0 import require, sha
from sources import ROOT
from virt_preflight_io import WORK, c2, commit, fault, guest, layout, old, rng

CASES = ('cut', 'request')
EXIT = {'cut': 86, 'request': 0}
COMMANDS = {'cut': '2890ebb2aaa294af17e2a0130899123042f204121879b13343cc4e3134b84c78',
            'request': '81017109732e2873f66c95544f92e75eeac3ec758ef3c15d4806fadc7ea9b178'}
PREFIX = 'ledger-handoff-xnu-'
SOURCE = ROOT/'probe/virt_handoff_xnu.c'
OBSERVER = 'fe320ee39331d22c2e0bc13839f587ba2c3382642359caaf43fb81cb561da59c'
REFERENCE = ROOT/'evidence/darwin-preflight-tcg.json'
PIN = '3a7f8c05ce89179ca3d4feb295c1a9abfcff1d4bdd8f0215321de298b7b43c16'
PLUGIN = 'handoff.bundle'
BINARY = '8d1e0ef911e66fee44268d1d9a67f7857c501e828088df22f0f57a4f42adcb38'
RETURN = layout.BASE+layout.INVOKE+0x40
POINTS = (
    (0x52570b8, 0xd503245f, 'finish', 1), (0x5257338, 0xb9000117, 'store', 0x44574d31),
    (0x525733c, 0xd5033f9f, 'valid_dsb', 0), (0x5257348, 0x6b17013f, 'compare', 0x44574d31),
    (0x5257378, 0xb900051f, 'close', 0), (0x525737c, 0xd5033f9f, 'close_dsb', 0),
    (0x5257388, 0x34000168, 'closed', 0), (0x52573d0, 0x97ffff38, 'publish_call', 3),
    (0x4eeb7f4, 0x34000080, 'returned', 1), (0x4eeb728, 0xd503245f, 'wrapper', 0x84000009),
    (0x4eeb73c, 0xd4000002, 'hvc', 0x84000009),
)
API = ('get_registers', 'insn_data', 'insn_size', 'insn_vaddr', 'outs', 'read_register', 'register_vcpu_init_cb',
       'register_vcpu_insn_exec_cb', 'register_vcpu_tb_trans_cb', 'tb_get_insn', 'tb_n_insns')


def inputs():
    require(sha(REFERENCE) == PIN and sha(SOURCE) == OBSERVER and sha(Path(span.__file__)) ==
            '1bd1c654565ec0348a6d729234b7a3b3cf8d4cda7b16085bae86a6157ac43b1c', 'different preflight or observer')
    sources = json.loads(REFERENCE.read_bytes())['sources']
    require(all(sha(ROOT/k) == h for k, h in sources.items()), 'preflight source drift')
    raw = (WORK/'virt-commit-fileset/kernel.macho').read_bytes()
    table = re.findall(r'\{(0x[0-9a-f]+), (0x[0-9a-f]+), "(\w+)"\}', SOURCE.read_text())
    require(prior.apfs.hash_bytes(raw) == layout.FILESET and len(POINTS) == 11 and
            table == [(hex(pos), hex(op), name) for pos, op, name, _ in POINTS] and
            all(struct.unpack_from('<I', raw, pos) == (op,) for pos, op, _, _ in POINTS) and
            RETURN == layout.BASE+POINTS[8][0] and POINTS[10][0] == POINTS[9][0]+20, 'wrong observation layout')
    return sources | {'probe/'+SOURCE.name: OBSERVER, 'tools/'+Path(__file__).name: sha(Path(__file__)),
                      'tools/span_image.py': sha(Path(span.__file__))}


def compile_plugin(tmp, include, library):
    span.lease.private(tmp)
    out = tmp/PLUGIN
    require(tmp.parent == WORK and not out.exists() and sha(SOURCE) == OBSERVER, 'wrong build location or observer')
    subprocess.run([span.lease.CC, '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-fvisibility=hidden',
                    '-isystem', include, '-isystem', span.DEV/'include/glib-2.0', '-isystem', span.GLIB/'lib/glib-2.0/include',
                    '-bundle', '-Wl,-undefined,dynamic_lookup', SOURCE, library, '-o', out], cwd=tmp, check=True,
                   stdin=subprocess.DEVNULL, timeout=40)
    symbols = [r.split() for r in span.probe.run('/usr/bin/nm', '-g', out).splitlines()]
    require([r[-1] for r in symbols if r[0] != 'U'] == ['_qemu_plugin_install', '_qemu_plugin_version'] and
            {r[-1] for r in symbols if r[0] == 'U' and r[-1].startswith('_qemu_plugin_')} ==
            {'_qemu_plugin_'+name for name in API} and out.stat().st_nlink == 1 and out.resolve() == out,
            'observer exports or read-only QEMU ABI changed')
    return out.read_bytes()


def twins():
    old.reserve()
    prior.trial.private(WORK)
    sources = inputs()
    include, lib = span.toolchain()
    with tempfile.TemporaryDirectory(dir=WORK) as left, tempfile.TemporaryDirectory(dir=WORK) as right:
        binary = compile_plugin(Path(left), include, lib)
        require(binary == compile_plugin(Path(right), include, lib) and len(binary) == 51696 and
                prior.apfs.hash_bytes(binary) == BINARY,
                'different observer builds')
    return binary, {'sources': sources, 'plugin_sha256': prior.apfs.hash_bytes(binary), 'preflight_sha256': PIN,
                    'manifest': layout.MANIFEST, 'guest_build_changed': False, 'efi': prior.expected_efi(),
                    'observer_builds': 2, 'qemu_sha256': span.QEMU, 'return_site': RETURN, 'points': len(POINTS)}


def template(rec, case):
    _, s, pcs = rec['inputs']
    cmd = rec['argv'].copy()
    prior.transport(cmd, s, pcs, rec['fields'])
    require(case in CASES and RETURN not in (s | pcs).values() and rec['manifest'] == layout.MANIFEST and
            s['_cycle_hvc'] == layout.BASE+POINTS[9][0] and s[prior.ticket.FINISH] == layout.BASE+POINTS[0][0] and
            cmd.count('cpu,nochain') == 1 and '-plugin' not in cmd, 'wrong fixed handoff transport')
    cmd[cmd.index('cpu,nochain')] = 'cpu,nochain,plugin'
    cmd[cmd.index('-dfilter')+1] += f',{RETURN:#x}+4'
    args = [*cmd, '-plugin', f'./{PLUGIN},mode={case}']
    require(prior.digest(args) == COMMANDS[case], 'unexpected observer launch')
    return args


def bind(tmp, rec, case, medium, binary):
    cmd = template(rec, case)
    stock = prior.original.bind(tmp, rec, 'clean', medium)
    slot = cmd.index(fault.DRIVE)
    plugin = tmp/PLUGIN
    require(len(cmd) == 93 and cmd.count('-no-reboot') == 1 and sha(Path(cmd[0])) == span.QEMU and
            stock[:slot]+[fault.DRIVE]+stock[slot+1:] == rec['argv'] and
            stock[slot] == fault.DRIVE.format(private=medium.checked_path()) and
            plugin.resolve() == plugin and plugin.is_file() and plugin.stat().st_uid == os.geteuid() and
            plugin.stat().st_nlink == 1 and plugin.stat().st_mode & 511 == 0o600 and plugin.read_bytes() == binary and
            prior.apfs.hash_bytes(binary) == BINARY,
            'not an isolated handoff pair')
    cmd[slot] = stock[slot]
    return cmd


def store(path, data):
    with path.open('xb') as fp:
        fp.write(data)
    require(path.read_bytes() == data, 'changed private artifact')


def stage(tmp, token, binary):
    with contextlib.redirect_stdout(sys.stderr):
        rec = prior.recipe(tmp, 'clean', token)
    require(rec['serial_tx'] == prior.audit.requests('clean', token) and len(rec['serial_tx']) == 6 and
            rec['efi'] == prior.expected_efi() and not (tmp/'checkpoint.conf').read_bytes(), 'not the clean recipe')
    store(tmp/PLUGIN, binary)
    return rec


def rehearsal():
    binary, record = twins()
    token = os.urandom(8).hex()
    with tempfile.TemporaryDirectory(dir=WORK) as name:
        tmp = Path(name)
        rec = stage(tmp, token, binary)
        with c2.DataMedium(commit.fresh()) as medium:
            pair = [bind(tmp, rec, k, medium, binary) for k in CASES]
            require(pair[0][:-1] == pair[1][:-1] and pair[0][-1] != pair[1][-1] and medium.snapshot() == commit.fresh(),
                    'not a matched pair')
    return record | {'argv_sha256': {k: prior.digest(template(rec, k)) for k in CASES}, 'guest_executed': False}


def dialogue(tmp, d, cmd, rec):
    pending = b''
    sent = 0
    prompt = guest.trace.PROMPT.encode()
    trace = tmp/'cpu.log'
    with (selectors.DefaultSelector() as sel, (d/'serial.log').open('xb') as log,
          subprocess.Popen(cmd, cwd=tmp, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as vm):
        sel.register(vm.stdout, selectors.EVENT_READ)
        end = time.monotonic()+480
        try:
            while True:
                require(time.monotonic() < end and shutil.disk_usage(ROOT).free > 12 << 30 and
                        (not trace.exists() or trace.stat().st_size < old.LIMIT), 'timeout, disk or trace reserve')
                if not sel.select(0.25):
                    continue
                chunk = os.read(vm.stdout.fileno(), 65536)
                if not chunk:
                    break
                log.write(chunk)
                pending += chunk
                require(log.tell() < 1 << 20 and b'panic(cpu' not in pending and b'boot refused' not in pending,
                        'guest error or serial budget')
                if prompt in pending:
                    require(pending.count(prompt) == 1 and sent < 6, 'extra prompt or unexpected restart return')
                    vm.stdin.write(rec['serial_tx'][sent].encode('ascii')+b'\r')
                    vm.stdin.flush()
                    pending = b''
                    sent += 1
            return {'qemu_exit': vm.wait(timeout=10), 'qemu_pid': vm.pid, 'sent': sent, 'host_signal': None}
        finally:
            if vm.poll() is None:
                vm.kill()
                vm.wait(timeout=10)


def collect():
    dry = rehearsal()
    binary, record = twins()
    require(dry == record | {'argv_sha256': dry['argv_sha256'], 'guest_executed': False}, 'observer drift')
    ledger = Path(tempfile.mkdtemp(prefix=PREFIX, dir=WORK))
    span.lease.private(ledger)
    print('ledger:', ledger, flush=True)
    store(ledger/'rehearsal.json', json.dumps(dry, indent=2, sort_keys=True).encode())
    store(ledger/PLUGIN, binary)
    token = os.urandom(8).hex()
    shared = None
    for case in CASES:
        old.reserve()
        d = ledger/case
        d.mkdir(mode=0o700)
        with tempfile.TemporaryDirectory(dir=d) as name:
            tmp = Path(name)
            rec = stage(tmp, token, binary)
            require((shared is None or shared == rec) and prior.digest(template(rec, case)) == dry['argv_sha256'][case],
                    'different guest recipe')
            shared = rec
            with c2.DataMedium(commit.fresh()) as medium:
                cmd = bind(tmp, rec, case, medium, binary)
                store(d/'checkpoint.conf', (tmp/'checkpoint.conf').read_bytes())
                old.reserve()
                try:
                    execution = dialogue(tmp, d, cmd, rec)
                finally:
                    if (tmp/'cpu.log').exists():
                        (tmp/'cpu.log').rename(d/'cpu.log')
                    snap = medium.snapshot()
                    store(d/'snapshot.zlib', zlib.compress(snap, 1))
                store(d/'run.json', json.dumps(rec | {'observer_argv': template(rec, case), 'execution': execution},
                                               indent=2).encode())
                require(snap == medium.snapshot() and rng.hashes(tmp, ticket=True) == rec['efi'] and
                        (tmp/PLUGIN).read_bytes() == binary and (tmp/'checkpoint.conf').read_bytes() == b'',
                        'changed guest files or unstable snapshot')
        print(case, 'capture only', execution, flush=True)
        prior.original.reset.detach.files(d, prior.FILES)
        require(execution['qemu_exit'] == EXIT[case] and execution['sent'] == 6 and
                (d/'cpu.log').read_bytes().count(b'@handoff ') == len(POINTS), 'unexpected exit or missing callback')
    return ledger


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--collect', action='store_true', help='new synthetic pair, never a replay')
    args = parser.parse_args()
    os.umask(0o077)
    if args.collect:
        collect()
    else:
        print(json.dumps(rehearsal(), sort_keys=True, indent=2))
