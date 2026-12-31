"""One fixed two-boot control for the independent receiver-readback fixture.

The first boot is the unchanged preflight transaction. The second boot uses a
separately built, receiver-only `get` supervisor. This module never edits the
qualified preflight, ticket, feedback, EL1 or XNU archives.
"""
import argparse
import contextlib
import json
import os
import selectors
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import uuid
import zlib
from pathlib import Path

import apfs
import virt_handoff_chain_build as build
import virt_handoff_chain_io as control
import virt_handoff_xnu_trace as sender
import virt_preflight as trial
import virt_preflight_io as prior
import virt_preflight_layout as base_layout
import virt_preflight_trace as audit
from r0 import require, sha
from sources import ROOT
from virt_handoff_xnu_io import c2, commit, fault, guest, old, rng
from virt_handoff_xnu_io import store as xnu_store
from virt_handoff_xnu_trace import ticket

BUILD = ROOT/'build/darwin-chain-mubpa7cj'
MANIFEST = 'a728a130171be86e62e2aa1dceb415e7db8c69e93bd9bcd13d6a2d9afce898aa'
KERNEL = '7607519b8013e1c11846eb7c5b4e229683551bfcfc80f2d58e1049293e284c2e'
ENVELOPE = '0b76b48f4782ae4aa7ec68dcdc48ea492fa81a88cbc42091f313dab0c9fdd702'
BUNDLE = '9c4da8c96020be906b5ffa711ae90dd1fc85f732c000e919646cdee2ab54efe1'
SOURCE = '3c90d61c83f85763f7550e84618c21418d0788b51dd537a2e1b4f16a1ab1ae35'
PREFIX = 'ledger-chain-receiver-'
SECOND = ('get', 'df', 'job', 'ticks', 'off')
FILES = (*prior.FILES, 'sender.zlib', 'rehearsal.json')
BANNER = control.BANNER
PROMPT = guest.trace.PROMPT
store = xnu_store


def encoded(value):
    return json.dumps(value, indent=2, allow_nan=False).encode()+b'\n'


def bundle(stock):
    require(apfs.hash_bytes(stock) == guest.STOCK, 'wrong three-module input')
    pins = (build.INIT, guest.PROGRAMS['job'])
    body = b''.join(sorted(bytes.fromhex(pin[1])+bytes([2, 0, 0, 0]) for pin in pins))
    ident = uuid.uuid5(uuid.NAMESPACE_URL, 'org.denali.tcg:'+body.hex())
    module = struct.pack('<I16sI', 2, ident.bytes, 2)+body
    offsets = struct.unpack_from('<3I', stock, 4)
    result = struct.pack('<5I', 4, *(i+4 for i in offsets), len(stock)+4)+stock[16:]+module
    require(len(module) == 72 and len(result) == 451340 and result[20:-72] == stock[16:] and
            body[:24] != body[24:] and apfs.hash_bytes(result) == BUNDLE, 'changed receiver bundle')
    return result


def expected_efi():
    previous = prior.expected_efi()
    changed = {'EFI/UniXNU/Payloads/'+k: pin for k, pin in (
        ('kernel.macho', KERNEL), ('kernel.macho.trustcache', BUNDLE), ('scratch.bin', ENVELOPE))}
    require(len(previous) == 7 and all(previous[k] != h for k, h in changed.items()), 'changed baseline EFI')
    return previous | changed


def sites():
    manifest = json.loads((BUILD/'chain.json').read_bytes())
    require(manifest == build.qualify(BUILD) and sha(BUILD/'chain.json') == MANIFEST and
            manifest['source'] == sha(Path(build.__file__)) == SOURCE and
            manifest['preflight_manifest'] == base_layout.MANIFEST and
            manifest['pins']['init.macho'] == build.INIT[0] and
            manifest['pins']['virt-commit-fileset/kernel.macho'] == KERNEL, 'changed receiver build')
    folder = BUILD/'virt-commit-fileset'
    info = json.loads((folder/'verified.json').read_bytes())
    require(info['sha256'] == KERNEL and info['text_delta'] == 0x4644000 and
            int(info['entry'], 16) == base_layout.BASE+0x4b93488 and info['branches'] == 0,
            'unexpected receiver fileset')
    kernel = BUILD/'virt-commit/mach.development.bcm2837'
    image = (folder/'kernel.macho').read_bytes()
    names = (*prior.store.SYMBOLS, *base_layout.POWER, rng.GET, rng.REPORT, rng.EVENT,
             *old.EXTRA, ticket.IN, ticket.OUT, ticket.EVENT, ticket.FINISH, base_layout.NOTIFY,
             base_layout.COPY, base_layout.HANDLER, base_layout.QUERY, base_layout.MAC,
             base_layout.audit.RELEASE, base_layout.IDENTITY)
    s = c2.addresses(kernel, info['text_delta'], names)
    base_layout.code(image, s)
    del s[base_layout.IDENTITY]
    calls = base_layout.RETURNS | {k: (v, '_native_ufs_store_write') for k, v in base_layout.SETUP.items()}
    for k, (pc, target) in old.CALLS.items():
        if k == 'write.ret':
            pc = 0x52588f0
        elif k in ('direct.ret', 'bits.ret', 'run.ret', 'commit.a', 'commit.b'):
            pc += 0x200
        calls[k] = (pc, target)
    for name, (pc, target) in calls.items():
        old.branch(image, pc-4, s[target]-base_layout.BASE)
        require(name not in s, 'duplicate continuation')
        s[name] = base_layout.BASE+pc
    extra = base_layout.GATES | {'syscall.ret': base_layout.SYSCALL, 'copy.ret': 0x4ee7e2c}
    require(not set(s).intersection(extra), 'duplicate gate or syscall site')
    s.update({k: base_layout.BASE+v for k, v in extra.items()})
    require(len(set(s.values())) == len(s) and not set(s.values()).intersection(manifest['pcs'].values()), 'PC alias')
    original, span = base_layout.prior.segment(kernel.read_bytes(), 2)
    moved, available = base_layout.prior.segment(image, 12)
    layout = json.loads((folder/'kernel.json').read_bytes())['statistics']['segment_layout']['__DATA']
    require(layout == {'old': hex(original), 'new': hex(moved), 'size': hex(span)} and span <= available and
            moved-original == 0x4b90000, 'wrong data mapping')
    addresses = c2.addresses(kernel, 0, tuple(base_layout.prior.FIELDS))
    fields = {}
    for name, (pos, width) in base_layout.prior.FIELDS.items():
        off = base_layout.prior.load_x8(image, base_layout.ACTION+pos, width)
        require(original <= addresses[name] <= original+span-width and
                addresses[name]+moved-original == base_layout.BASE+off, 'wrong loaded field')
        fields[name] = off
    return s, manifest['pcs'], fields


def inputs():
    base = control.inputs()
    require(sha(BUILD/'chain.json') == MANIFEST and sha(Path(build.__file__)) == SOURCE, 'receiver build drift')
    return base | {'tools/virt_handoff_chain_build.py': SOURCE,
                   'tools/virt_handoff_chain_receiver.py': sha(Path(__file__)),
                   'build/darwin-chain-mubpa7cj/chain.json': MANIFEST}


def template(rec):
    report, s, pcs = rec['inputs']
    args = rec['argv'].copy()
    prior.transport(args, s, pcs, rec['fields'])
    require(report['sha256'] == KERNEL and rec['manifest'] == MANIFEST and rec['efi'] == expected_efi() and
            not set(control.EXTRA.values()).intersection((s | pcs).values()) and
            not set(control.EXTRA).intersection(s | pcs), 'unexpected receiver guest or return PC')
    args.remove('-no-reboot')
    args[args.index('-dfilter')+1] += ''.join(f',{address:#x}+4' for address in control.EXTRA.values())
    require(len(args) == 90 and prior.digest(args) == control.COMMAND, 'different receiver transport')
    return args


def check_sites(raw, s):
    control.check_sites(raw, s)


def recipe(tmp, token):
    tx = audit.requests('clean', token)
    old.reserve()
    require(tmp.resolve() == tmp and tmp.is_relative_to(prior.WORK) and tmp != prior.WORK and tmp.is_dir() and
            not list(tmp.iterdir()) and tmp.stat().st_mode & 0o777 == 0o700 and
            tmp.stat().st_uid == os.geteuid(), 'not an empty private stage')
    expected = expected_efi()
    s, pcs, fields = sites()
    before = commit.fresh()
    claim = ticket.window(before)
    with contextlib.redirect_stdout(sys.stderr):
        report = c2.stage(tmp, BUILD, True, commit=('create', claim))
    require(report['profile'] == prior.store.PROFILE and report['adt_keys'] == ['RAMDisk', 'TrustCache'] and
            report['branches'] == 0 and report['sha256'] == KERNEL and report['store_claim'] == claim.hex(),
            'not the receiver fileset or initial claim')
    guest.attach_console(tmp, report, stock=True, store=True, cycle=True)
    trust = tmp/guest.PAYLOAD/'kernel.macho.trustcache'
    require(report['guest_trust_sha256'] == guest.STOCK and report['args'].count(ticket.CREATE) == 1 and
            report['adt_normalized_sha256'] == 'a02aea82b92e83f6a53e215eb37bb7f1c6d9f49d6b209db5ee1ea9975c31d3b2',
            'wrong receiver arguments, profile or ADT')
    trust.write_bytes(bundle(trust.read_bytes()))
    report['guest_trust_sha256'] = sha(trust)
    rng.stage(BUILD, tmp, report)
    rng.hashes(tmp)
    shutil.copyfile(BUILD/'ticket/BootRng.efi', tmp/'synthetic'/rng.LOADER)
    report['tcg_rng_loader'] = ticket.DRIVER['BootRng.efi']
    efi = rng.hashes(tmp, ticket=True)
    require(efi == expected and report['envelope_sha256'] == ENVELOPE and report['guest_trust_sha256'] == BUNDLE and
            apfs.hash_bytes(report['args'].encode()) == prior.ARGS, 'different receiver boot inputs')
    args = [report, s, pcs]
    cmd = prior.store.command_template(tmp, args)
    for event in (*prior.power.TRACE, 'pci_cfg_write'):
        cmd.extend(['-trace', 'enable='+event])
    cmd.extend(['-icount', 'shift=3,align=off,sleep=on'])
    rng.argv(cmd)
    cmd.extend(['-device', ticket.DEVICE])
    cmd[cmd.index(prior.store.DRIVE)] = fault.DRIVE
    for event in (*fault.EXTRA, 'mmio_start_success', 'mmio_stopped'):
        cmd.extend(['-trace', 'enable=pci_nvme_'+event])
    prior.transport(cmd, s, pcs, fields)
    check_sites((tmp/guest.PAYLOAD/'kernel.macho').read_bytes(), s)
    require(token not in str(cmd) and token.encode() not in before and token.encode() not in commit.inputs(BUILD) and
            all(token.encode() not in (tmp/'synthetic'/p).read_bytes() for p in efi), 'wrong receiver trace or input')
    with (tmp/'checkpoint.conf').open('x') as fp:
        fp.write('')
    return {'inputs': args, 'efi': efi, 'argv': cmd, 'manifest': MANIFEST, 'serial_tx': tx, 'fields': fields}


def bind(tmp, rec, medium):
    args = template(rec)
    stock = rec['argv'].copy()
    require(stock.count(fault.DRIVE) == stock.count('-no-reboot') == stock.count(ticket.DEVICE) == 1 and
            stock[stock.index(fault.DRIVE)-1] == '-drive' and stock.count('-drive') == 4 and
            medium.snapshot() == commit.fresh() and (tmp/'checkpoint.conf').read_bytes() == b'' and
            rng.hashes(tmp, ticket=True) == rec['efi'], 'wrong private receiver stage')
    path = medium.checked_path()
    require(':' not in str(path), 'invalid private medium')
    replacement = fault.DRIVE.format(private=path)
    stock[stock.index(fault.DRIVE)] = replacement
    args[args.index(fault.DRIVE)] = replacement
    return args


def rehearsal():
    old.reserve()
    trial.private(prior.WORK)
    pins = inputs()
    sites()
    require(sha(BUILD/'chain.json') == MANIFEST and sha(Path(build.__file__)) == SOURCE, 'receiver drift')
    with tempfile.TemporaryDirectory(dir=prior.WORK) as name, c2.DataMedium(commit.fresh()) as medium:
        tmp = Path(name)
        rec = recipe(tmp, os.urandom(8).hex())
        args = bind(tmp, rec, medium)
        require('-no-reboot' not in args and medium.snapshot() == commit.fresh() and pins == inputs(), 'staging drift')
    return {'sources': pins, 'manifest': MANIFEST, 'preflight_manifest': base_layout.MANIFEST,
            'efi': rec['efi'], 'argv_sha256': prior.digest(rec['argv']),
            'warm_argv_sha256': prior.digest(args), 'bundle_sha256': BUNDLE, 'envelope_sha256': ENVELOPE,
            'guest_executed': False, 'host_restage': False}


def dialogue(tmp, ledger, medium, rec, cmd):
    commands = [*rec['serial_tx'], *SECOND]
    sent = 0
    pending = b''
    cpu = tmp/'cpu.log'
    prefix = None
    with (selectors.DefaultSelector() as sel, (ledger/'serial.log').open('xb') as log,
          subprocess.Popen(cmd, cwd=tmp, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as vm):
        sel.register(vm.stdout, selectors.EVENT_READ)
        end = time.monotonic()+900
        try:
            while True:
                require(time.monotonic() < end and shutil.disk_usage(ROOT).free > 12 << 30 and
                        (not cpu.exists() or cpu.stat().st_size < old.LIMIT), 'time, VM, disk or trace budget')
                if vm.poll() is not None:
                    break
                if not sel.select(0.25):
                    continue
                chunk = os.read(vm.stdout.fileno(), 65536)
                if not chunk:
                    break
                log.write(chunk)
                pending += chunk
                require(log.tell() < 1 << 20 and not any(tag in pending for tag in
                        (b'panic(cpu', b'boot refused', b'unknown command', b'restart refused', b'firmware retained')),
                        'unexpected receiver guest failure')
                if PROMPT.encode() not in pending:
                    continue
                log.flush()
                require(pending.count(PROMPT.encode()) == 1 and pending.count(BANNER) == int(sent in (0, 6)),
                        'not a single prompt or wrong firmware boundary')
                if sent == 5:
                    prefix = control.checkpoint(tmp, ledger, medium, rec, (ledger/'serial.log').read_bytes())
                    print('sender: stopped, verified before restart', flush=True)
                if sent == 6:
                    require(b'TCG-TICKET: generation 1' in pending and b'MACH Reboot' in pending and
                            (sender.RESET+'\n').encode() in cpu.read_bytes(), 'no real firmware successor')
                    print('receiver: firmware and PID 1', flush=True)
                if sent == len(commands)-1:
                    # `off` is the final guest request; wait for the real shutdown exit below.
                    vm.stdin.write(commands[sent].encode('ascii')+b'\r')
                    vm.stdin.flush()
                    sent += 1
                    pending = b''
                    continue
                if sent == len(commands):
                    require(False, 'extra prompt after receiver halt')
                vm.stdin.write(commands[sent].encode('ascii')+b'\r')
                vm.stdin.flush()
                sent += 1
                pending = b''
            require(vm.poll() is not None, 'guest did not exit after receiver halt')
            rc = vm.wait(timeout=10)
            log.write(vm.stdout.read())
            require(rc == 0 and sent == len(commands) and prefix is not None, 'unexpected receiver termination')
            return {'qemu_pid': vm.pid, 'parent_pid': os.getpid(), 'qemu_exit': rc, 'host_signal': None,
                    'sent': sent, 'sender_prefix': prefix}
        finally:
            if vm.poll() is None:
                vm.kill()
                vm.wait(timeout=10)


def collect():
    dry = rehearsal()
    old.reserve()
    ledger = Path(tempfile.mkdtemp(prefix=PREFIX, dir=prior.WORK))
    print('ledger:', ledger, flush=True)
    xnu_store(ledger/'rehearsal.json', encoded(dry))
    token = os.urandom(8).hex()
    with tempfile.TemporaryDirectory(dir=ledger) as name, c2.DataMedium(commit.fresh()) as medium:
        tmp = Path(name)
        rec = recipe(tmp, token)
        cmd = bind(tmp, rec, medium)
        xnu_store(ledger/'checkpoint.conf', (tmp/'checkpoint.conf').read_bytes())
        require(inputs() == dry['sources'], 'changed receiver control')
        old.reserve()
        try:
            outcome = dialogue(tmp, ledger, medium, rec, cmd)
        finally:
            if (tmp/'cpu.log').exists():
                (tmp/'cpu.log').rename(ledger/'cpu.log')
            after = medium.snapshot()
            xnu_store(ledger/'snapshot.zlib', zlib.compress(after, 1))
        xnu_store(ledger/'run.json', encoded(rec | {'warm_argv': template(rec), 'receiver_tx': list(SECOND),
                                                'execution': outcome}))
        require(after == medium.snapshot() and rng.hashes(tmp, ticket=True) == rec['efi'] and
                (tmp/'checkpoint.conf').read_bytes() == b'' and inputs() == dry['sources'],
                'changed drive, source, EFI, or injection rule')
    prior.original.reset.detach.files(ledger, FILES)
    print('capture only:', outcome['qemu_pid'], outcome['sent'], outcome['host_signal'], outcome['qemu_exit'], flush=True)
    return ledger


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--collect', action='store_true', help='launch one new isolated receiver control')
    args = parser.parse_args()
    os.umask(0o077)
    if args.collect:
        collect()
    else:
        sys.stdout.buffer.write(encoded(rehearsal()))
