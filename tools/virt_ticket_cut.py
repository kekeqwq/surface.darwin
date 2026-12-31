"""Stop this new QEMU child during the post-rename reply, before clean detach.

No crash hook in XNU, no clock or device manipulation. A late stop or a
truncated storage trace is not evidence. The cold reader is a separate process.
"""
import os
import re
import selectors
import signal
import struct
import subprocess
import time

import apfs
import virt_ticket as t
from r0 import require
from virt_ticket import commit, data, guest, store

PREFIX = b'saved: 4096'
REPLY = 'saved: 4096 bytes, fsync and rename OK\n'


def interrupt(d, cmd, tx, *, barrier=False):
    pattern = 'br[0-3]' if barrier else 'put'
    trigger = b'barrier returned; descriptor closed' if barrier else PREFIX
    require(type(barrier) is bool and len(tx) == 2 and tx[0] == 'df' and
            re.fullmatch(pattern+' [a-f0-9]{16}', tx[1]), 'wrong interruption commands')
    with (subprocess.Popen(cmd, cwd=d, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as vm,
          selectors.DefaultSelector() as selector, (d/'serial.log').open('xb') as fp):
        selector.register(vm.stdout, selectors.EVENT_READ)
        end = time.monotonic()+315
        pending = b''
        index = 0
        try:
            while time.monotonic() < end:
                if not selector.select(2):
                    continue
                chunk = os.read(vm.stdout.fileno(), 65536)
                require(chunk, 'guest exited before cut')
                pending += chunk
                if index == 2 and trigger in pending:
                    vm.kill()
                    require(vm.wait(timeout=12) == -signal.SIGKILL, 'not a host-killed QEMU process')
                    fp.write(chunk)
                    fp.write(vm.stdout.read())
                    return vm.pid
                fp.write(chunk)
                require(len(pending) < 1 << 20 and b'panic(cpu' not in pending and b'boot refused' not in pending,
                        'unexpected interruption target')
                if guest.trace.PROMPT.encode() in pending:
                    require(index < 2, 'missed cut')
                    vm.stdin.write(tx[index].encode('ascii')+b'\r')
                    vm.stdin.flush()
                    pending = b''
                    index += 1
            raise TimeoutError('did not observe the post-rename reply')
        finally:
            if vm.poll() is None:
                vm.kill()
                vm.wait(timeout=12)


def prefix():
    # Creation, kernel marker and user page. No teardown metadata or final Flush.
    start = commit.prefix_ops()
    flush = (0, 0, 0)
    bits = (1, commit.FIRST+8, 8)
    return (start+start[:2]+[(2, commit.FIRST, 8), bits, flush, (1, commit.FIRST, 8), flush]+start[:2]+
            [(1, commit.FIRST+167*8, 8), bits, (1, commit.FIRST+178*8, 8), bits])


def check_bus(early, body):
    ops = prefix()
    require(not any(k in early for k in ('pci_nvme_write', 'pci_nvme_flush')) and
            all(' opc 0x2 ' in row for row in early.splitlines() if 'pci_nvme_io_cmd' in row) and
            [row for row in body.splitlines() if 'pci_nvme_' in row] == list(data.bus_lines(ops)),
            'not the exact interrupted command prefix')
    return ops


def inspect(log, cpu, rec, token, work, before, after):
    boot_id = (work/'md0/root/boot.id').read_bytes()
    report, s, pcs = rec['inputs']
    observed = guest.trace.verify_startup(log, cpu, report, s, guest.INIT, True)
    def pc(name):
        return f' PC={s[name]:016x} '
    forbidden = (commit.STOP, t.FINISH, t.OUT, '_unmount', '_safedounmount', '_VFS_UNMOUNT', '_panic', '_load_dylinker',
                 '_native_ufs_store_write_cached', '_sp11_nvme_probe_ecam')
    require(all(k not in observed for k in forbidden) and 'panic(cpu' not in log and 'unmounting volume' not in log,
            'already detached, wrong guest or unclean termination point')
    prompt = guest.trace.PROMPT
    reply = (prompt+'df\n/  hfs  root_device  ro\n/System/Volumes/Data  apfs  /dev/disk1s1  rw\n'+
             prompt+'put '+token+'\n')
    require(log.count(prompt) == 2 and log.count(token) == 1 and log.count(reply) == 1 and
            log.split(reply)[1].startswith(PREFIX.decode()) and REPLY.startswith(log.split(reply)[1]),
            'cut was not in the post-rename response')
    require(data.records(cpu, s, commit.EVENT) == [(1, 1, 0, 292)] and
            data.records(cpu, s, t.EVENT) == [(1, 0, 1, 292)] and
            data.records(cpu, s, t.IN) == [struct.unpack('<4Q', t.window(before))] and
            [r[1:] for r in data.records(cpu, s, commit.FENCE)] == [(7, 0, 1)] and
            cpu.index(pc(t.IN)) < cpu.index(pc(t.EVENT)) < cpu.index(pc(commit.FENCE)) < cpu.index(pc('_mount')),
            'incorrect store qualification or unexpected closure')
    early, body = cpu.split(pc(commit.BEGIN))
    ops = check_bus(early, body)
    require([r[1:3] for r in data.records(cpu, s, '_sp11_nvme_write')] == [(b, n) for op, b, n in ops if op == 1] and
            len(data.records(cpu, s, '_sp11_nvme_flush')) == 2, 'write path mismatch')
    marker = commit.check_overlay(commit.inputs(work), before, after, ops)
    require(marker == {165} and store.file_page(token, after) == 176, 'lost marker or user page')
    user = cpu.split(f' PC={pcs["init_start"]:016x} ')[1]
    _, io = user.split(pc('_fsync'))
    window, post = io.split(pc('_sys_close'), 1)
    require(pc('_VNOP_FSYNC') in window and post.count(pc('_rename')) == 1 and
            post.index(pc('_rename')) < post.index(pc('_open')) < post.index(pc('_write')) and
            any(r[2:4] == (1408, 8) for r in data.records(window, s, data.REQUEST)), 'missing user FUA, close or rename')
    commit.marker_transfer(window, {176}, True)
    rows = guest.trace.user_rows(cpu, pcs)
    base = guest.trace.bootstrap_receipts(boot_id, 1)[:-4]
    events = [r for r in rows if not (r[0] == 'init_receipt' and r[1][0] == 0x40)]
    base.append(('init_receipt', (0x60, 1, 1, 1, 0, 0, 0, 0)))
    require(events == base and cpu.rsplit(' PC=', 1)[1].startswith(f'{s["_cnwrite"]:016x} ') and
            'PSTATE=' in cpu.rsplit(' PC=', 1)[1], 'cut outside console reply or incomplete checkpoint')
    return {'el0': len(rows), 'writes': 6, 'flushes': 2, 'commands': len(ops), 'controller_stopped': False,
            'input': apfs.hash_bytes(before), 'output': apfs.hash_bytes(after), 'host_signal': 'SIGKILL',
            'file_receipt_before_cut': False, 'unmount_entered': pc('_unmount') in cpu,
            'page': 176, 'ticket_events': [[1, 0, 1, 292]], 'store_events': [[1, 1, 0, 292]]}
