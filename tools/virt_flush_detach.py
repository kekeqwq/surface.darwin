"""Check the failure between the scratch VFS detach and the ticket readback, on the feedback guest."""
import struct

import apfs
import virt_detach_trace as trace
import virt_feedback_trace as feedback
from r0 import require
from virt_detach_io import RUN, commit, data
from virt_feedback_io import NOTIFY, ticket
from virt_late_io import FLUSH, READ, RETURNS, c2, old

STATE = [(1, 1, 0, 292), (2, 3, 1, 49), (3, 34, 2, 1)]
TICKETS = [(1, 0, 1, 292)]


def path():
    # The exact same 14 successful logical requests through the end of VFS_UNMOUNT.
    # STOP's first command is a Flush; there must be no subsequent readback at all.
    good = trace.path('clean')
    pos = good.index(commit.STOP)+1
    tail = [commit.EVENT, '_cycle_observe']*2+['stop.ret', 'syscall.ret']
    require(good[pos:] == [FLUSH]+[READ]*259+[ticket.OUT, ticket.EVENT]+tail, 'unexpected clean STOP path')
    return good[:pos]+[FLUSH]+tail


def vfs(rows, s):
    # The controller verifier binds every continuation; lifecycle binds the three notifications.
    projected = [r for r in rows if r.key not in RETURNS and r.key != NOTIFY]
    names = [r.key for r in projected]
    i = names.index('_unmount')
    j = names.index('syscall.ret', i)
    calls = projected[i:j+1]
    require(i >= 2 and names[i:j+1] == path() and names[i-2:i] == ['init_receipt', '_unix_syscall'] and
            projected[i-2].rc == 97 and calls[0].regs[26:28] == (159, 159) and
            names[j+1:j+8] == ['_unix_syscall', '_statfs64', 'syscall.ret', '_unix_syscall', '_getpid',
                               'syscall.ret', 'init_receipt'] and projected[j+7].rc == 98 and
            all(names.count(k) == 1 for k in ('_unmount', '_safedounmount', '_dounmount', '_VFS_UNMOUNT', commit.STOP))
            and '_mount_iterreset' not in names, 'bad detach path, retry or readback after failed Flush')
    by = {}
    for r in calls:
        by.setdefault(r.key, r)
    mount, flags, ctx = by['_safedounmount'].regs[:3]
    require(mount and ctx and not flags and by['_mac_mount_check_umount'].regs[:2] == (ctx, mount) and
            by['_mount_ref'].regs[:2] == by['_mount_drop'].regs[:2] == (mount, 0) and
            by['_dounmount'].regs[:4] == (mount, 0, 1, ctx) and by['_VFS_SYNC'].regs[:3] == (mount, 1, ctx) and
            by['_VFS_UNMOUNT'].regs[:3] == (mount, 0, ctx) and by['_vflush'].regs[:3] == (mount, 0, 0x19) and
            [r.regs[2] for r in calls if r.key == '_vflush' and r.regs[0] == mount] == [0x19, 0x11, 0x10, 2, 2] and
            [r.regs[1] for r in calls if r.key == '_VNOP_IOCTL'] == [0x80186416]*7, 'different mount, mode or flags')
    codes = {}
    for ret in ('mac.ret', 'ref.ret', 'drop.ret', 'sync.ret', 'flush.ret', 'unmount.ret', 'safe.ret', 'stop.ret'):
        target = old.CALLS[ret][1]
        value = trace.returns(by[target], by[ret], s[ret])
        if ret not in ('ref.ret', 'drop.ret', 'stop.ret'):
            codes[target] = value
    codes['_unmount'] = trace.returns(calls[0], calls[-1], s['syscall.ret'])
    require(not any(codes.values()) and not trace.returns(by['_dounmount'], by['safe.ret'], s['safe.ret']),
            'unexpected error returned to the filesystem or PID 1')
    requests = [n for n, r in enumerate(calls) if r.key == data.REQUEST]
    for index, (page, n) in zip(requests, trace.barrier.RANGES+trace.CLOSE, strict=True):
        req, direct = calls[index:index+2]
        run = calls[index+6]
        done, ret = calls[index+11:index+13]
        require(req.regs[:2] == direct.regs[:2] and req.regs[2:4] == (page*8, n*8) and
                direct.regs[2:4] == (page*4096, n*4096) and run.key == RUN and run.regs[2:4] == (page, n) and
                done.key == 'commit.b' and trace.returns(run, done, s['commit.b']) == 1 and ret.key == 'direct.ret' and
                trace.returns(direct, ret, s['direct.ret']) == 0, 'wrong overlay request, publication or status')
    require(len(requests) == 14 and not any(r.rc for r in rows if r.key == 'direct.ret') and
            not set(names[j:]).intersection((data.REQUEST, data.DIRECT, READ, FLUSH, '_sp11_nvme_write')),
            'early error or I/O after unmount')
    return {'vfs_returns': codes, 'unmount_flags': flags, 'direct_returns': [0]*14, 'wait_mode': 1,
            'withref': 1, 'syscall': 159, 'vfs_projection': len(calls)}


def transitions(rows):
    selected = [i for i, r in enumerate(rows) if r.key == NOTIFY]
    require(len(selected) == 3 and selected[0] >= 2 and sum(r.key == commit.EVENT for r in rows) == 3 and
            sum(r.key == '_cycle_observe' for r in rows) == 3, 'missing or repeated storage feedback')
    for i, args, event in zip(selected, STATE, feedback.TRANSITIONS['eio'], strict=True):
        src, observed, note = rows[i-2:i+1]
        require(src.key == commit.EVENT and observed.key == '_cycle_observe' and
                src.regs[:4] == observed.regs[:4] == args and note.regs[:4] == event and
                observed.frame == note.frame and observed.regs[30] == note.regs[30] and
                observed.psr & 0x3df == note.psr & 0x3df == 0x204, 'wrong commit counts or feedback transition')
    require(selected[2]+1 < len(rows) and rows[selected[1]-3].key == 'final.flush' and rows[selected[1]-3].rc == 0xfffffff9 and
            selected[2] == selected[1]+3 and rows[selected[2]+1].key == 'stop.ret', 'error outside final Flush')
    return [list(v) for v in STATE]


def lifecycle(cpu, rows, s, before):
    names = [r.key for r in rows]
    forbidden = (ticket.FINISH, ticket.OUT, '_cycle_action', '_cycle_invoke', '_reboot', '_panic', '_panic_with_options',
                 '_panic_trap_to_debugger', '_load_dylinker', '_cs_invalid_page', '_native_ufs_store_write_cached',
                 '_sp11_nvme_probe_ecam', '_vfs_unmountall', 'final.read')
    require(not set(names).intersection(forbidden) and 'virtio_blk_handle_write' not in cpu and 'qemu_system_' not in cpu
            and [int(m[1], 16) for m in ticket.power.PSCI.finditer(cpu)] ==
            [0x80000000, 0x84000050, 0x84000000, 0x8400000a, 0x8400000a] and cpu.count('arm_psci_call') == 5,
            'unexpected dispatch, candidate digest, reset, panic or stray access')
    watch = ['_load_init_program', apfs.MOUNT, commit.BEGIN, '_sp11_nvme_init', '_sp11_nvme_parse_gpt', ticket.IN,
             ticket.EVENT, commit.FENCE, apfs.SEED, data.ATTACH, apfs.MODE, '_native_ufs_store_open', '_mount',
             '_vnode_setasfirmlink', '_vnode_setasfirmlink', '_cycle_install', '_load_init_program_at_path',
             '_unmount', commit.STOP, 'final.flush', 'stop.ret']
    require([k for k in names if k in watch] == watch and
            data.records(cpu, s, ticket.IN) == [struct.unpack('<4Q', ticket.window(before))] and
            data.records(cpu, s, ticket.EVENT) == TICKETS and
            [r[1:] for r in data.records(cpu, s, commit.FENCE)] == [(7, 0, 1)] and
            [r[0] for r in data.records(cpu, s, '_native_ufs_store_open')] == [commit.BLOCKS], 'wrong ticket or fence')
    require(data.records(cpu, s, apfs.EVENT) == [(1, 0, 0, 0), (2, 144, 144, 1), (3, c2.MD_SIZE, commit.SIZE, 1),
            (4, 1, 1, 1), (10, 1, 1, 0), (5, 1, 1, 0), (6, 0, 0, 1), (7, 1, 1, 1), (8, 0, 1, 0), (9, 0, 0, 3),
            (11, 0, 0, 0), (12, 0, 0, 0)], 'wrong APFS state or RamBlock errors')
    parts = cpu.split(f' PC={s[apfs.EVENT]:016x} ')
    apfs.marker_io(parts[8], parts[9], s, True)
    commit.marker_transfer(parts[8], {165}, True)
    drive, = data.records(cpu, s, apfs.RAM)
    require([r[0] for r in data.records(cpu, s, data.ATTACH)] == [drive[0]] and
            all(r[0] == drive[0] and 0 < r[3] <= commit.SIZE//512-r[2] for r in data.records(cpu, s, data.REQUEST)),
            'wrong RamBlock identity or geometry')
    return {'ticket_events': [list(v) for v in TICKETS], 'out_digest': False, 'successor_published': False,
            'ramblock_errors': 0, 'store_events': transitions(rows)}
