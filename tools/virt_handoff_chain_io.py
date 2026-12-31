"""Two successive firmware boots of the unchanged preflight image, one private QEMU process.

The receiver has no get command. Ask only df and job; do not misrepresent an
open write fence as an actual write. Default is a rehearsal, not a VM launch.
"""
import argparse
import contextlib
import json
import os
import selectors
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import zlib
from pathlib import Path

import virt_handoff_xnu_io as xnu
import virt_handoff_xnu_trace as sender
from r0 import require, sha
from sources import ROOT
from virt_handoff_xnu_io import (
    WORK,
    c2,
    commit,
    fault,
    guest,
    layout,
    old,
    prior,
    rng,
    store,
)
from virt_handoff_xnu_trace import audit, data, late, pre, ticket, trace

PREFIX = 'ledger-chain-control-'
REFERENCE = ROOT/'evidence/darwin-handoff-xnu-tcg.json'
PIN = '2a69a8ffb54decf50a3e145e4011613d8e6f7093202bb0dbe6d65dfa55885f57'
COMMAND = '6024555a84b2cc6f2b4372269245256e542d2a8f1245a80c0b1c2971f0c3c393'
FENCE_RET = 'fence.ret'
EXTRA = {sender.RET: xnu.RETURN, FENCE_RET: layout.BASE+0x525818c}
FILES = (*prior.FILES, 'sender.zlib', 'rehearsal.json')
BANNER = b'UEFI firmware (version edk2-'
SECOND = ('df', 'job')


def encoded(value):
    return json.dumps(value, indent=2, allow_nan=False).encode()+b'\n'


def inputs():
    require(sha(REFERENCE) == PIN and sha(WORK/'preflight.json') == layout.MANIFEST, 'different preflight input')
    baseline = json.loads(REFERENCE.read_bytes())
    pins = baseline['sources']
    require(len(pins) == 33 and all(sha(ROOT/k) == h for k, h in pins.items()) and
            all(sha(WORK/'tree/.cache/xnu-work'/k) == h for k, h in baseline['xnu_sources'].items()), 'input drift')
    return pins | {'tools/'+Path(__file__).name: sha(Path(__file__))}


def template(rec):
    report, s, pcs = rec['inputs']
    args = rec['argv'].copy()
    prior.transport(args, s, pcs, rec['fields'])
    require(report['sha256'] == layout.FILESET and rec['manifest'] == layout.MANIFEST and rec['efi'] == prior.expected_efi()
            and not set(EXTRA.values()).intersection((s | pcs).values()) and not set(EXTRA).intersection(s | pcs),
            'unexpected guest or return PC')
    args.remove('-no-reboot')
    args[args.index('-dfilter')+1] += ''.join(f',{address:#x}+4' for address in EXTRA.values())
    require(len(args) == 90 and prior.digest(args) == COMMAND, 'different warm transport')
    return args


def check_sites(raw, s):
    for name, target, opcode in ((sender.RET, ticket.FINISH, '80000034'), (FENCE_RET, commit.FENCE, 'e80300aa')):
        pos = EXTRA[name]-layout.BASE
        old.branch(raw, pos-4, s[target]-layout.BASE)
        require(raw[pos:pos+4].hex() == opcode, 'wrong immediate return instruction: '+name)


def stage(tmp, token):
    with contextlib.redirect_stdout(sys.stderr):
        rec = prior.recipe(tmp, 'clean', token)
    require(rec['serial_tx'] == audit.requests('clean', token) and (tmp/'checkpoint.conf').read_bytes() == b'',
            'only the fixed preflight transaction')
    check_sites((tmp/guest.PAYLOAD/'kernel.macho').read_bytes(), rec['inputs'][1])
    return rec


def bind(tmp, rec, medium):
    args = template(rec)
    stock = prior.original.bind(tmp, rec, 'clean', medium)
    i = stock.index(fault.DRIVE.format(private=medium.checked_path()))
    require(stock[:i]+[fault.DRIVE]+stock[i+1:] == rec['argv'] and sha(Path(args[0])) == xnu.span.QEMU and
            medium.snapshot() == commit.fresh(), 'not the fresh preflight drive')
    args[args.index(fault.DRIVE)] = stock[i]
    return args


def rehearsal():
    old.reserve()
    prior.trial.private(WORK)
    pins = inputs()
    with tempfile.TemporaryDirectory(dir=WORK) as name, c2.DataMedium(commit.fresh()) as medium:
        tmp = Path(name)
        rec = stage(tmp, os.urandom(8).hex())
        args = bind(tmp, rec, medium)
        require('-no-reboot' not in args and medium.snapshot() == commit.fresh() and pins == inputs(), 'staging drift')
    return {'sources': pins, 'reference': PIN, 'efi': rec['efi'], 'argv_sha256': COMMAND, 'extra_sites': EXTRA,
            'fixed_commands_per_boot': [6, len(SECOND)], 'guest_executed': False, 'host_restage': False}


def stop_prefix(cpu, s, pcs, snapshot):
    """Inspect a complete, immutable prefix through STOP, not a partially flushed final CPU packet."""
    mark = f' PC={s["stop.ret"]:016x} '
    first, tail = cpu.split(mark)
    packet, rest = tail.split(' PC=', 1)
    head = first+mark+packet
    require('pci_nvme_' not in rest and 'pci_cfg_write' not in rest and 'arm_psci_call' not in rest and
            head.count('arm_psci_call') == 5, 'I/O or reset after STOP')
    rows = trace.rows(head, s | EXTRA, pcs)
    pre.controller(head, rows, s, 'clean')
    audit.revoke(head, rows, s, 'clean')
    late.lifecycle(head, rows, s, 'control', commit.fresh(), snapshot)
    pos, = [i for i, r in enumerate(rows) if r.key == commit.FENCE]
    require(rows[pos+1].key == FENCE_RET and trace.returns(rows[pos], rows[pos+1], EXTRA[FENCE_RET]) == 0 and
            rows[pos+2].key == commit.EVENT and rows[-1].key == 'stop.ret' and
            not data.records(head, s, ticket.FINISH), 'missing fence return or early FINISH')
    return head


def checkpoint(tmp, ledger, medium, rec, log):
    _, s, pcs = rec['inputs']
    snapshot = medium.snapshot()
    head = stop_prefix((tmp/'cpu.log').read_bytes().decode('ascii'), s, pcs, snapshot)
    token = rec['serial_tx'][1].removeprefix('put ')
    require(log.count(BANNER) == 1 and log.count(token.encode()) == 1 and log.count(audit.fb.STATUS['clean'].encode()) == 1
            and log.count(guest.trace.PROMPT.encode()) == 6 and not any(t in log for t in
            (b'power: normal', b'NOT confirmed', b'unknown command', b'restart refused')) and
            prior.store.file_page(token, snapshot) == 176 and rng.hashes(tmp, ticket=True) == rec['efi'] and
            snapshot == medium.snapshot(), 'unstable sender, interrupted storage or wrong prompt')
    store(ledger/'sender.zlib', zlib.compress(snapshot, 1))
    require(snapshot == medium.snapshot(), 'changed medium before restart')
    return {'length': len(head), 'sha256': prior.apfs.hash_bytes(head.encode()), 'serial_length': len(log),
            'serial_sha256': prior.apfs.hash_bytes(log)}


def dialogue(tmp, ledger, medium, rec, cmd):
    prompt = guest.trace.PROMPT.encode()
    commands = [*rec['serial_tx'], *SECOND]
    sent = 0
    pending = b''
    cpu = tmp/'cpu.log'
    with (selectors.DefaultSelector() as sel, (ledger/'serial.log').open('xb') as log,
          subprocess.Popen(cmd, cwd=tmp, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as vm):
        sel.register(vm.stdout, selectors.EVENT_READ)
        end = time.monotonic()+820
        try:
            while True:
                require(vm.poll() is None and time.monotonic() < end and shutil.disk_usage(ROOT).free > 12 << 30 and
                        (not cpu.exists() or cpu.stat().st_size < old.LIMIT), 'time, VM, disk or trace budget')
                if not sel.select(0.25):
                    continue
                chunk = os.read(vm.stdout.fileno(), 65536)
                log.write(chunk)
                pending += chunk
                require(chunk and log.tell() < 1 << 20 and not any(tag in pending for tag in
                        (b'panic(cpu', b'boot refused', b'unknown command', b'restart refused', b'firmware retained')),
                        'unexpected guest failure')
                if prompt not in pending:
                    continue
                log.flush()
                require(pending.count(prompt) == 1 and pending.count(BANNER) == int(sent in (0, 6)),
                        'not a single prompt or wrong firmware boundary')
                if sent == 5:
                    prefix = checkpoint(tmp, ledger, medium, rec, (ledger/'serial.log').read_bytes())
                    print('sender: stopped, verified before restart', flush=True)
                if sent == 6:
                    require(b'TCG-TICKET: generation 1' in pending and b'MACH Reboot' in pending and
                            (sender.RESET+'\n').encode() in cpu.read_bytes(), 'no real firmware successor')
                    print('receiver: firmware and PID 1', flush=True)
                if sent == len(commands):
                    break
                vm.stdin.write(commands[sent].encode('ascii')+b'\r')
                vm.stdin.flush()
                sent += 1
                pending = b''
            vm.send_signal(signal.SIGTERM)
            require(vm.wait(timeout=10) == 0, 'unexpected guest termination')
            log.write(vm.stdout.read())
            return {'qemu_pid': vm.pid, 'parent_pid': os.getpid(), 'qemu_exit': vm.returncode, 'host_signal': 'SIGTERM',
                    'sent': sent, 'sender_prefix': prefix}
        finally:
            if vm.poll() is None:
                vm.kill()
                vm.wait(timeout=10)


def collect():
    dry = rehearsal()
    old.reserve()
    ledger = Path(tempfile.mkdtemp(prefix=PREFIX, dir=WORK))
    print('ledger:', ledger, flush=True)
    store(ledger/'rehearsal.json', encoded(dry))
    token = os.urandom(8).hex()
    with tempfile.TemporaryDirectory(dir=ledger) as name, c2.DataMedium(commit.fresh()) as medium:
        tmp = Path(name)
        rec = stage(tmp, token)
        cmd = bind(tmp, rec, medium)
        store(ledger/'checkpoint.conf', (tmp/'checkpoint.conf').read_bytes())
        require(inputs() == dry['sources'], 'changed control')
        old.reserve()
        try:
            outcome = dialogue(tmp, ledger, medium, rec, cmd)
        finally:
            if (tmp/'cpu.log').exists():
                (tmp/'cpu.log').rename(ledger/'cpu.log')
            after = medium.snapshot()
            store(ledger/'snapshot.zlib', zlib.compress(after, 1))
        store(ledger/'run.json', encoded(rec | {'warm_argv': template(rec), 'receiver_tx': list(SECOND),
                                                'execution': outcome}))
        require(after == medium.snapshot() == prior.store.read_snapshot(ledger/'sender.zlib') and
                rng.hashes(tmp, ticket=True) == rec['efi'] and (tmp/'checkpoint.conf').read_bytes() == b'' and
                inputs() == dry['sources'], 'changed drive, source, EFI, or injection rule')
    prior.original.reset.detach.files(ledger, FILES)
    print('capture only:', outcome['qemu_pid'], outcome['sent'], outcome['host_signal'], flush=True)
    return ledger


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--collect', action='store_true', help='launch one new isolated two-boot control')
    args = parser.parse_args()
    os.umask(0o077)
    if args.collect:
        collect()
    else:
        sys.stdout.buffer.write(encoded(rehearsal()))
