"""Check the receiver's file operation separately from its later APFS metadata writes."""
from r0 import require
from virt_detach_trace import returns
from virt_handoff_chain_bus import (
    CLOSE_READ,
    CLOSE_WRITE,
    REUSED,
    STORE_READ,
    STORE_WRITE,
)
from virt_handoff_chain_io import commit, data, late, trace


def reopen(rows, s):
    start, end = [i for i, r in enumerate(rows) if r.key == 'init_receipt' and r.rc in (96, 97)]
    calls = rows[start+1:end]
    names = ['_open', '_open', '_read', '_read', '_sys_close', '_write', '_write', '_write']
    entries = [r for r in calls if r.key in names]
    exits = [r for r in calls if r.key == 'syscall.ret']
    require([r.key for r in entries] == names and len(exits) == len(names) and
            [returns(a, b, s['syscall.ret']) for a, b in zip(entries, exits, strict=True)] == [2]+[0]*7 and
            [r.regs[2:4] for r in calls if r.key == data.REQUEST] == [(176*8, 8)] and
            [r.rc for r in calls if r.key == 'direct.ret'] == [0], 'wrong saved file read, EOF or console returns')


def requests(calls, s):
    """One logical write may submit a second, bitmap-only NVMe write."""
    geometry = tuple((p, 1) for p in CLOSE_READ)+CLOSE_WRITE
    starts = [i for i, r in enumerate(calls) if r.key == data.REQUEST]
    ends = [i for i, r in enumerate(calls) if r.key == 'direct.ret']
    run = trace.capture.RUN
    require(len(starts) == len(ends) == len(geometry), 'wrong unmount request count')
    for index, (a, b, (page, count)) in enumerate(zip(starts, ends, geometry, strict=True)):
        group = calls[a:b+1]
        read = index < len(CLOSE_READ)
        if read:
            body = [STORE_READ, late.READ, 'store.read']
        else:
            bitmap = [STORE_WRITE, late.WRITE, 'write.ret', 'run.ret'] if page not in REUSED else []
            body = [STORE_WRITE, late.WRITE, 'write.ret', 'bits.ret', run, *bitmap, 'commit.b']
        require([r.key for r in group] == [data.REQUEST, data.DIRECT, *body, 'direct.ret'],
                'mismatched direct I/O or bitmap update')
        req, direct, store = group[:3]
        require(req.regs[0] == calls[starts[0]].regs[0] != 0 and req.regs[:2] == direct.regs[:2] and
                req.regs[2:4] == (page*8, count*8) and direct.regs[2:4] == (page*4096, count*4096) and
                store.regs[:2] == (page+2, count) and returns(direct, group[-1], s['direct.ret']) == 0,
                'unconfirmed unmount transfer')
        if not read:
            require(group[6].regs[2:4] == (page, count) and returns(group[6], group[-2], s['commit.b']) == 1,
                    'unconfirmed overlay update')
    return len(starts)


def unmount(rows, s):
    names = [r.key for r in rows]
    begin, = [i for i, name in enumerate(names) if name == '_unmount']
    end = names.index('syscall.ret', begin)
    calls = rows[begin:end+1]
    # MAC authorization is before safedounmount. Only requests within VFS_UNMOUNT
    # belong to this close; earlier mount and file reads must not pad the count.
    path = ['_unmount', '_VFS_ROOT', '_mac_mount_check_umount', 'mac.ret', '_mount_ref', 'ref.ret',
            '_safedounmount', '_dounmount', '_mount_drop', 'drop.ret', '_VFS_SYNC', 'sync.ret', '_vflush',
            'flush.ret', '_VFS_UNMOUNT', *['_vflush']*4, 'unmount.ret', 'safe.ret', commit.STOP, 'stop.ret']
    require([r.key for r in calls if r.key in path] == path and '_mount_iterreset' not in names and
            not (set(names[:begin]+names[end+1:]) & (set(path)-{'_VFS_ROOT'})) and
            names[begin-2:begin] == ['init_receipt', '_unix_syscall'] and rows[begin-2].rc == 97 and
            calls[0].regs[26:28] == (159, 159) and names[end-1] == 'stop.ret' and
            names[end+1:end+8] == ['_unix_syscall', '_statfs64', 'syscall.ret', '_unix_syscall', '_getpid',
                                   'syscall.ret', 'init_receipt'] and rows[end+7].rc == 98,
            'wrong unmount path or receipt boundary')
    by = {r.key: r for r in reversed(calls)}
    mount, flags, ctx = by['_safedounmount'].regs[:3]
    require(mount and ctx and not flags and by['_mac_mount_check_umount'].regs[:2] == (ctx, mount) and
            by['_mount_ref'].regs[:2] == by['_mount_drop'].regs[:2] == (mount, 0) and
            by['_dounmount'].regs[:4] == (mount, 0, 1, ctx) and by['_VFS_SYNC'].regs[:3] == (mount, 1, ctx) and
            by['_VFS_UNMOUNT'].regs[:3] == (mount, 0, ctx) and
            [r.regs[2] for r in calls if r.key == '_vflush' and r.regs[0] == mount] == [0x19, 0x11, 0x10, 2, 2],
            'wrong detach mount, wait mode or flags')
    codes = {'_unmount': returns(calls[0], calls[-1], s['syscall.ret'])}
    for name in ('mac.ret', 'ref.ret', 'drop.ret', 'sync.ret', 'flush.ret', 'unmount.ret', 'safe.ret', 'stop.ret'):
        target = trace.capture.CALLS[name][1]
        code = returns(by[target], by[name], s[name])
        if name not in ('ref.ret', 'drop.ret', 'stop.ret'):  # void
            codes[target] = code
    require(not any(codes.values()) and returns(by['_dounmount'], by['safe.ret'], s['safe.ret']) == 0,
            'nonzero VFS or unmount return')
    close = rows[names.index('_VFS_UNMOUNT'):names.index('unmount.ret')]
    count = requests(close, s)
    require(sum(r.key == 'direct.ret' for r in calls) == count and
            not any(r.rc for r in rows if r.key == 'direct.ret'), 'extra or failed direct I/O')
    return {'vfs_returns': codes, 'unmount_flags': flags, 'syscall': 159, 'wait_mode': 1, 'withref': 1,
            'direct_reads': len(CLOSE_READ), 'direct_writes': len(CLOSE_WRITE), 'direct_returns': [0]*count}
