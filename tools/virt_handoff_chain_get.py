"""Fixed two-boot TCG readback. Stop the host child after the last prompt, not via a guest power request.

Both boots use the same read-only EFI set and the same get-capable supervisor.
The earlier receiver pilot sent an unsupported off command. Never reuse that ledger.
"""
import argparse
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

import virt_handoff_chain_receiver as image
from r0 import require, sha
from sources import ROOT
from virt_handoff_chain_io import (
    BANNER,
    COMMAND,
    FILES,
    WORK,
    c2,
    commit,
    encoded,
    fault,
    old,
    prior,
    rng,
    sender,
    store,
    xnu,
)

PREFIX = 'ledger-chain-get-'
SOURCE = 'e104e7dcad1c86196375baf67dc133697d74534a850ce35ef03b0b1269baaac8'
SECOND = ('df', 'get', 'df', 'job', 'ticks')
PROMPT = image.PROMPT.encode('ascii')


def inputs():
    require(sha(Path(image.__file__)) == SOURCE, 'changed receiver image builder or transport')
    return image.inputs() | {'tools/'+Path(__file__).name: sha(Path(__file__))}


def bind(tmp, rec, medium):
    args = image.bind(tmp, rec, medium)
    expected = image.template(rec)
    i = expected.index(fault.DRIVE)
    require(args == expected[:i]+[fault.DRIVE.format(private=medium.checked_path())]+expected[i+1:] and
            sha(Path(args[0])) == xnu.span.QEMU and medium.snapshot() == commit.fresh() and
            '-no-reboot' not in args and '-plugin' not in args, 'different child, private disk, or arguments')
    return args


def description():
    return {'sources': inputs(), 'manifest': image.MANIFEST, 'preflight_manifest': image.base_layout.MANIFEST,
            'efi': image.expected_efi(), 'argv_sha256': prior.COMMAND, 'warm_argv_sha256': COMMAND,
            'qemu_sha256': xnu.span.QEMU, 'receiver_commands': list(SECOND), 'host_signal': 'SIGTERM',
            'guest_executed': False, 'host_restage': False}


def rehearsal():
    old.reserve()
    prior.trial.private(WORK)
    dry = description()
    with tempfile.TemporaryDirectory(dir=WORK) as name, c2.DataMedium(commit.fresh()) as medium:
        tmp = Path(name)
        token = os.urandom(8).hex()
        rec = image.recipe(tmp, token)
        bind(tmp, rec, medium)
        require(rec['efi'] == dry['efi'] and prior.digest(rec['argv']) == dry['argv_sha256'] and
                prior.digest(image.template(rec)) == dry['warm_argv_sha256'] and dry == description() and
                list(SECOND) == prior.store.requests('reopen', token), 'non-repeatable staging or receiver input')
    return dry


def stable(before, after, token):
    require(before != after and before[:commit.START] == after[:commit.START] and before[commit.END:] == after[commit.END:]
            and all(prior.store.file_page(token, snap) == 176 for snap in (before, after)),
            'missing changes, changed protected bytes or missing user page')


def dialogue(tmp, ledger, medium, rec, cmd):
    token = rec['serial_tx'][1].removeprefix('put ')
    commands = [*rec['serial_tx'], *SECOND]
    require(rec['serial_tx'] == prior.audit.requests('clean', token) and list(SECOND) == prior.store.requests('reopen', token)
            and cmd == bind(tmp, rec, medium), 'unexpected guest requests or command line')
    sent, pending, prefix = 0, b'', None
    cpu = tmp/'cpu.log'
    with (selectors.DefaultSelector() as sel, (ledger/'serial.log').open('xb') as log,
          subprocess.Popen(cmd, cwd=tmp, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as vm):
        sel.register(vm.stdout, selectors.EVENT_READ)
        end = time.monotonic()+900
        try:
            while True:
                require(vm.poll() is None and time.monotonic() < end and shutil.disk_usage(ROOT).free > 12 << 30 and
                        (not cpu.exists() or cpu.stat().st_size < old.LIMIT), 'VM, time, space or trace budget')
                if not sel.select(0.25):
                    continue
                chunk = os.read(vm.stdout.fileno(), 65536)
                log.write(chunk)
                pending += chunk
                require(chunk and log.tell() < 1 << 20 and not any(tag in pending for tag in
                        (b'panic(cpu', b'boot refused', b'unknown command', b'restart refused', b'firmware retained',
                         b'NOT confirmed', b'isolated: store absent')), 'unexpected guest failure')
                if PROMPT not in pending:
                    continue
                log.flush()
                require(pending.count(PROMPT) == 1 and pending.count(BANNER) == int(sent in (0, 6)),
                        'wrong firmware or user boundary')
                if sent == 5:
                    prefix = image.control.checkpoint(tmp, ledger, medium, rec, (ledger/'serial.log').read_bytes())
                    print('sender: stopped, verified before restart', flush=True)
                if sent == 6:
                    require(b'TCG-TICKET: generation 1' in pending and b'MACH Reboot' in pending and
                            (sender.RESET+'\n').encode() in cpu.read_bytes(), 'not the successor')
                    print('receiver: firmware and PID 1', flush=True)
                if sent == len(commands):
                    head, sep, tail = (ledger/'serial.log').read_bytes().rpartition(BANNER)
                    require(sep and head.count(BANNER) == 1 and prefix is not None, 'missing boot')
                    prior.store.console((sep+tail).decode('ascii', 'replace').replace('\r', ''), 'reopen', token)
                    snap = medium.snapshot()
                    stable(prior.store.read_snapshot(ledger/'sender.zlib'), snap, token)
                    require(snap == medium.snapshot() and rng.hashes(tmp, ticket=True) == rec['efi'], 'unstable receiver')
                    break
                vm.stdin.write(commands[sent].encode('ascii')+b'\r')
                vm.stdin.flush()
                sent += 1
                pending = b''
            vm.send_signal(signal.SIGTERM)
            require(vm.wait(timeout=10) == 0, 'unexpected QEMU termination')
            log.write(vm.stdout.read())
            require(snap == medium.snapshot(), 'last prompt was not stable')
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
        rec = image.recipe(tmp, token)
        cmd = bind(tmp, rec, medium)
        store(ledger/'checkpoint.conf', (tmp/'checkpoint.conf').read_bytes())
        require(dry == description(), 'changed input')
        old.reserve()
        try:
            outcome = dialogue(tmp, ledger, medium, rec, cmd)
        finally:
            if (tmp/'cpu.log').exists():
                (tmp/'cpu.log').rename(ledger/'cpu.log')
            after = medium.snapshot()
            store(ledger/'snapshot.zlib', zlib.compress(after, 1))
        store(ledger/'run.json', encoded(rec | {'warm_argv': image.template(rec), 'receiver_tx': list(SECOND),
                                               'execution': outcome}))
        stable(prior.store.read_snapshot(ledger/'sender.zlib'), after, token)
        require(after == medium.snapshot() and rng.hashes(tmp, ticket=True) == rec['efi'] and
                (tmp/'checkpoint.conf').read_bytes() == b'' and dry == description(), 'unstable capture')
    prior.original.reset.detach.files(ledger, FILES)
    print('capture only:', outcome['qemu_pid'], outcome['sent'], outcome['host_signal'], flush=True)
    return ledger


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--collect', action='store_true', help='launch one new fixed two-boot TCG capture')
    args = parser.parse_args()
    os.umask(0o077)
    if args.collect:
        collect()
    else:
        sys.stdout.buffer.write(encoded(rehearsal()))
