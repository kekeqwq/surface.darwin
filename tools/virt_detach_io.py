"""Observe one ordinary PID 1 unmount on fresh, disposable ticket guests.

Only the fixed blkdebug rule changes. No selectable media, arguments, reset,
forced detach, or guest changes. Capture and qualification are separate.
"""
import json
import os
import selectors
import shutil
import signal
import struct
import subprocess
import tempfile
import time
import zlib
from pathlib import Path

import apfs
import virt_checkpoint_io as fault
import virt_ticket_loss as loss
from r0 import require, sha
from sources import ROOT
from virt_ticket import c2, commit, data, guest, rng, store

WORK = loss.REFERENCE
PREFIX = 'ledger-detach-'
CASES = ('eio', 'clean')
RULE = {'eio': fault.CONFIG, 'clean': ''}
FILES = ('run.json', 'serial.log', 'cpu.log', 'snapshot.zlib', 'checkpoint.conf')
PINS = {
    'virt-commit/vfs_syscalls.c': 'd3dd20beb248cb32dd78e14517f4908e31ff59d56827abd2ca7d396c9ef07003',
    'virt-commit/virt_commit.cpp': '2a4fadfa5e184fa91e5bc03922c1cedb0efcb91a067441573547ae7eb7530d2f',
    'virt-commit/mach.development.bcm2837': '7aa8267f8490591eeb0b1b8e42ab3d4d2d66482ba9aa193a79a374be37c767a4',
    'virt-commit/mach.development.map': 'fd52e402a3f9184b0e42858c2ea902b2b8fb589b306e5b53a03443de4f8c85e1',
    'virt-commit-fileset/kernel.macho': 'cec68cd79af0e046584640c5cf6f92786c8d0049626e64beef6bf6b116bd8792',
    'virt-commit-fileset/verified.json': '9a0098fc5a82fe0f5da45c09292eed0c9adb33ffd4a4e0cf4f2aed5396b22a18',
}
RUN = '__ZN7persist7Overlay9commitRunIN14NativeRamBlock8StoreOpsEEEbRT_yj'
EXTRA = ('_mount_ref', '_mount_drop', '_mount_iterreset', '_VFS_SYNC', '_vflush', '_VNOP_IOCTL', '_unix_syscall', RUN)
# KC offsets after BL, not call-site guesses based on the final serial output.
CALLS = {
    'mac.ret': (0x4c1cf0c, '_mac_mount_check_umount'), 'ref.ret': (0x4c1cf30, '_mount_ref'),
    'safe.ret': (0x4c1cf5c, '_safedounmount'), 'stop.ret': (0x4c1cf8c, commit.STOP),
    'drop.ret': (0x4c1d408, '_mount_drop'), 'sync.ret': (0x4c1d42c, '_VFS_SYNC'),
    'flush.ret': (0x4c1d4a4, '_vflush'), 'unmount.ret': (0x4c1d4c0, '_VFS_UNMOUNT'),
    'write.ret': (0x52586e8, '_sp11_nvme_write'), 'direct.ret': (0x52507c4, data.DIRECT),
    'bits.ret': (0x5251f10, '_native_ufs_store_write'), 'run.ret': (0x52541b0, '_native_ufs_store_write'),
    'commit.a': (0x52512b8, RUN), 'commit.b': (0x5251960, RUN),
}
BASE = 0xfffffff007004000
SYSCALL = 0x5071998
LIMIT = 16 << 20


def reserve():
    require(os.geteuid() != 0 and shutil.disk_usage(ROOT).free > (12 << 30)+(400 << 20),
            'non-root, 12 GiB and temporary staging reserve required')


def branch(image, pos, dest, opcode=37):
    word, = struct.unpack_from('<I', image, pos)
    delta = ((word & 0x3ffffff) ^ 0x2000000) - 0x2000000
    require(word >> 26 == opcode and pos + 4*delta == dest, 'wrong branch at '+hex(pos))


def sites(report, symbols):
    for name, digest in PINS.items():
        p = WORK/name
        require(p.resolve() == p and sha(p) == digest, 'detach input drift: '+name)
    require(int(report['base'], 16) == BASE and report['text_delta'] == 0x4644000 and
            report['sha256'] == PINS['virt-commit-fileset/kernel.macho'], 'wrong fileset')
    image = (WORK/'virt-commit-fileset/kernel.macho').read_bytes()
    full = c2.addresses(WORK/'virt-commit/mach.development.bcm2837', report['text_delta'], (*symbols, *EXTRA))
    require(all(full[k] == v for k, v in symbols.items()) and set(full)-set(symbols) == set(EXTRA), 'symbol drift')
    for name, (ret, target) in CALLS.items():
        branch(image, ret-4, full[target]-BASE)
        full[name] = BASE+ret
    branch(image, 0x4c1d0cc, full['_dounmount']-BASE, 5)  # tail call retains the unmount LR
    require(full['_unix_syscall']+0x320 == BASE+SYSCALL and
            image[SYSCALL-4:SYSCALL+4].hex() == '11093fd7fa0300aa', 'indirect syscall dispatch changed')
    full['syscall.ret'] = BASE+SYSCALL
    require(len(set(full.values())) == len(full), 'aliased call points')
    return {k: v for k, v in full.items() if k not in symbols}


def recipe(tmp, case, token):
    require(case in CASES and fault.CONFIG == '[inject-error]\nevent = "write_aio"\niotype = "write"\n'
            'sector = "32800"\nerrno = "5"\nonce = "on"\n', 'not the fixed synthetic NXSB experiment')
    rec = loss.recipe(tmp, 'create', token, cut=False)
    report, symbols, pcs = rec['inputs']
    more = sites(report, symbols)
    cmd = rec['argv']
    require(cmd.count('-dfilter') == cmd.count(store.DRIVE) == cmd.count('-no-reboot') == 1 and
            cmd[cmd.index('-D')+1] == 'cpu.log' and token not in str(cmd) and token.encode() not in commit.inputs(WORK)
            and all(token.encode() not in (tmp/'synthetic'/p).read_bytes() for p in rec['efi']), 'unexpected inputs')
    index = cmd.index('-dfilter')+1
    require(cmd[index] == ','.join(f'{x:#x}+4' for x in (0x4cb97488, *symbols.values(), *pcs.values())),
            'wrong ticket trace points')
    cmd[index] += ''.join(f',{x:#x}+4' for x in more.values())
    symbols.update(more)
    cmd[cmd.index(store.DRIVE)] = fault.DRIVE
    for event in (*fault.EXTRA, 'mmio_start_success', 'mmio_stopped'):
        cmd.extend(['-trace', 'enable=pci_nvme_'+event])
    with (tmp/'checkpoint.conf').open('x') as fp:
        fp.write(RULE[case])
    return rec


def bind(tmp, rec, case, medium, before):
    require(type(medium) is c2.DataMedium and medium.snapshot() == before == commit.fresh() and case in CASES and
            (tmp/'checkpoint.conf').read_bytes() == RULE[case].encode() and rng.hashes(tmp, ticket=True) == rec['efi'],
            'only an independent fresh DataMedium and fixed fault rule')
    cmd = rec['argv'].copy()
    require(cmd.count(fault.DRIVE) == 1 and cmd[cmd.index(fault.DRIVE)-1] == '-drive' and cmd.count('-drive') == 4,
            'unexpected scratch transport')
    path = medium.checked_path()
    require(':' not in str(path), 'invalid blkdebug path')
    cmd[cmd.index(fault.DRIVE)] = fault.DRIVE.format(private=path)
    return cmd


def exchange(tmp, d, cmd, rec):
    """Never infer a guest error from silence. On PID 1 check failure wait for its park loop."""
    _, s, pcs = rec['inputs']
    tx = rec['serial_tx']
    stop = f' PC={pcs["init_receipt"]:016x} X00={255:016x} '.encode()
    pause = f' PC={s["_select"]:016x} '.encode()
    prompt = guest.trace.PROMPT.encode()
    sent = 0
    pending = b''
    trace = tmp/'cpu.log'
    with (selectors.DefaultSelector() as sel, (d/'serial.log').open('xb') as log,
          subprocess.Popen(cmd, cwd=tmp, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as vm):
        sel.register(vm.stdout, selectors.EVENT_READ)
        end = time.monotonic()+480
        try:
            while time.monotonic() < end:
                require(vm.poll() is None and shutil.disk_usage(ROOT).free > 12 << 30 and
                        (not trace.exists() or trace.stat().st_size < LIMIT), 'guest exit, disk or trace budget')
                if sel.select(0.25):
                    chunk = os.read(vm.stdout.fileno(), 65536)
                    log.write(chunk)
                    pending += chunk
                    require(chunk and log.tell() < 1 << 20 and b'panic(cpu' not in pending and b'boot refused' not in pending,
                            'unexpected guest failure')
                    if prompt in pending:
                        require(pending.count(prompt) == 1, 'lost prompt boundary')
                        if sent == len(tx):
                            break
                        vm.stdin.write(tx[sent].encode('ascii')+b'\r')
                        vm.stdin.flush()
                        pending = b''
                        sent += 1
                elif sent == 2 and trace.exists():
                    with trace.open('rb') as fp:
                        fp.seek(max(0, trace.stat().st_size-131072))
                        tail = fp.read(131072)
                    if stop in tail and tail.split(stop)[-1].count(pause) >= 2:
                        break
            else:
                raise TimeoutError('neither full dialogue nor confirmed EL0 park loop')
            vm.send_signal(signal.SIGTERM)
            require(vm.wait(timeout=10) == 0, 'unexpected VM termination')
            log.write(vm.stdout.read())
            return {'qemu_pid': vm.pid, 'sent': sent, 'host_signal': 'SIGTERM', 'qemu_exit': vm.returncode}
        finally:
            if vm.poll() is None:
                vm.kill()
                vm.wait(timeout=10)


def capture(ledger, case, token):
    reserve()
    loss.t.private(WORK, ledger)
    require(ledger.name.startswith(PREFIX) and case in CASES, 'not a private detach fixture')
    before = commit.fresh()
    require(token.encode() not in before, 'challenge present on fresh disk')
    d = ledger/case
    d.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(dir=d) as stage, c2.DataMedium(before) as medium:
        tmp = Path(stage)
        rec = recipe(tmp, case, token)
        cmd = bind(tmp, rec, case, medium, before)
        with (d/'checkpoint.conf').open('xb') as fp:
            fp.write((tmp/'checkpoint.conf').read_bytes())
        try:
            result = exchange(tmp, d, cmd, rec)
        finally:
            if (tmp/'cpu.log').exists():
                (tmp/'cpu.log').rename(d/'cpu.log')
            after = medium.snapshot()
            with (d/'snapshot.zlib').open('xb') as fp:
                fp.write(zlib.compress(after, 1))
        require(rng.hashes(tmp, ticket=True) == rec['efi'] and medium.snapshot() == after and
                (tmp/'checkpoint.conf').read_bytes() == RULE[case].encode(), 'unstable input or output')
        with (d/'run.json').open('x') as fp:
            json.dump(rec | {'execution': result}, fp, indent=2)
    print(case, 'captured only', result, apfs.hash_bytes(after), flush=True)


def collect():
    reserve()
    os.umask(0o077)
    ledger = Path(tempfile.mkdtemp(prefix=PREFIX, dir=WORK))
    print('ledger:', ledger, flush=True)
    token = os.urandom(8).hex()
    for case in CASES:
        capture(ledger, case, token)
    return ledger
