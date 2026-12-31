"""Read raw QEMU checkpoints, controller completions and APFS graphs for the detach pair."""
import re
from typing import NamedTuple

import apfs
import virt_barrier as barrier
import virt_detach_io as capture
import virt_ticket_catalog as catalog
from r0 import require
from system_trace import OFF, ON
from virt_detach_io import BASE, CASES, WORK, commit, data, fault, store

# Exact read-only EFI traffic (without the two newly enabled CC.EN events),
# independently measured on the archived checkpoint-io guest before BEGIN.
FIRMWARE = '320492d77eeabb46d647152a36141a1fdf6c28f95f6c2ccf91dda009373c7b68'
CLOSE = [(153, 2), (184, 3), (27, 4), (3, 1), (138, 1), (4, 1), (0, 1)]
IO_ERROR = 0xe00002ca


class Row(NamedTuple):
    key: str
    regs: tuple
    sp: int
    psr: int

    @property
    def rc(self):
        return self.regs[0] & 0xffffffff

    @property
    def frame(self):
        return self.regs[29], self.sp


def rows(cpu, symbols, pcs):
    names = {v: k for k, v in (symbols | pcs).items()}
    physical = 0x48004000+symbols['__start']-BASE
    names[physical] = 'entry'
    require(len(names) == 1+len(symbols)+len(pcs) and physical == 0x4cb97488, 'ambiguous PC map')
    result = []
    residues = {}
    for b in cpu.split(' PC=')[1:]:
        pc = int(b[:16], 16)
        key = names.get(pc)
        regs = re.findall(r'\bX(\d\d)=([0-9a-f]{16})\b', b)
        state = re.findall(r'  SP=([0-9a-f]{16})\nPSTATE=([0-9a-f]{16}) \S+ (EL\dt|EL\dh) ', b)
        mode = 'EL1h' if not result else 'EL0t' if key in pcs else 'EL1t'
        require(key and (key == 'entry') == (not result) and b[16:21] == ' X00=' and
                [int(n) for n, _ in regs] == list(range(31)) and len(state) == 1 and state[0][2] == mode and
                b.count('PSTATE=') == 1, 'unknown, partial or wrong-level CPU event')
        sp, psr = (int(v, 16) for v in state[0][:2])
        # This LC_UNIXTHREAD exec stack is pointer-aligned, not necessarily
        # 16-aligned. Bind receipts to their own exec, never to a prior job.
        require(psr & 15 == {'EL1h': 5, 'EL1t': 4, 'EL0t': 0}[mode] and sp and not sp % (8 if key in pcs else 16),
                'wrong PSTATE or stack')
        if key in pcs:
            role, kind = key.split('_')
            if kind == 'start':
                residues[role] = sp % 16
            require(residues.get(role) == sp % 16, 'wrong EL0 stack residue within exec')
        result.append(Row(key, tuple(int(v, 16) for _, v in regs), sp, psr))
    require(result and len(result) == cpu.count('PSTATE=') == cpu.count(' PC='), 'truncated CPU stream')
    return result


def returns(entry, ret, address):
    require(entry.regs[30] == address and entry.frame == ret.frame and entry.psr & 0x3df == ret.psr & 0x3df == 0x204,
            'wrong LR, caller frame or mode: '+ret.key)
    return ret.rc


def commands(case):
    require(case in CASES, 'unknown detach case')
    ops = barrier.commands('full')
    require(len(ops) == 319 and ops[-2:] == [(1, 32800, 8), (1, 32776, 8)], 'checkpoint geometry changed')
    if case == 'eio':
        return ops[:-1]
    for page, n in CLOSE:
        ops.extend([(1, commit.FIRST+(page+2)*8, n*8), (1, commit.FIRST+8, 8)])
    return ops+[(0, 0, 0)]+commit.prefix_ops()[:2]+commit.prefix_ops()[35:]


def expected_bus(case):
    if case == 'eio':
        yield from fault.expected_bus('full')
        return
    ops = commands(case)
    lines = iter(data.bus_lines(ops))
    for cid in range(1, 5+len(ops)):
        yield next(lines)
        if cid > 4:
            yield next(lines)
            if ops[cid-5][0]:
                yield f"pci_nvme_rw_cb cid {cid} blk 'scratch'"
        yield f'pci_nvme_enqueue_req_completion cid {cid} cqid {int(cid > 4)} dw0 0x0 dw1 0x0 status 0x0'
    require(next(lines, None) is None, 'unaccounted bus lines')


def traffic(text):
    return [line for line in text.splitlines() if 'pci_nvme_' in line and line+'\n' not in (ON, OFF)]


def check_commands(case, early, body):
    boot = traffic(early)
    require(apfs.hash_bytes('\n'.join(boot).encode()) == FIRMWARE and
            sum(v.startswith('pci_nvme_read ') for v in boot) == 136 and
            all(' opc 0x2 ' in row for row in boot if 'pci_nvme_io_cmd' in row), 'wrong firmware I/O')
    require(traffic(body) == list(expected_bus(case)), 'unexpected command, completion, error, CID or LBA')
    return commands(case)


def medium(case, token, before, after):
    ops = commands(case)
    completed = ops[:-1] if case == 'eio' else ops
    seed = commit.inputs(WORK)
    require(before == commit.fresh() and token.encode() not in before and
            commit.check_overlay(seed, before, after, completed) == {165} and store.file_page(token, after) == 176,
            'unqualified writes, missing marker or missing file page')
    image, bits = catalog.view(seed, after)
    graph = catalog.current(image)
    ck = catalog.ck
    page = commit.PAGE
    require(image[165*page:166*page] == seed[165*page:166*page].replace(b'Denali-Memory-1\n', commit.MARKER) and
            ck.header(image[page:2*page]) == (1, 5, ck.CPM, 0), 'wrong marker or checkpoint map')
    if case == 'eio':
        require(graph == barrier.BASE and bits.bit_count() == 17 and not bits & 4 and
                image[2*page:3*page] == seed[2*page:3*page] and
                ck.header(image[2*page:3*page]) == (1, 1, ck.NXSB, 0), 'published failed checkpoint')
    else:
        require(graph == barrier.PAIR | {'xid': 6} and bits & 5 == 5 and
                ck.header(image[2*page:3*page]) == (1, 5, ck.NXSB, 0), 'wrong clean unmount graph')
    return {'input': apfs.hash_bytes(before), 'output': apfs.hash_bytes(after), 'overlay_pages': bits.bit_count(),
            'marker_page': 165, 'file_page': 176, 'block0': graph, 'map_xid': 5,
            'nxsb_page2_xid': ck.header(image[2*page:3*page])[1]}


def io_returns(trace, case, symbols):
    """Every store write has a bounded request, a driver return and a store return.

    A successful store result is 1, not the ordinary kernel success value 0.
    The failing data command must not be followed by a bitmap publication.
    """
    names = ('_native_ufs_store_write', '_sp11_nvme_write', 'write.ret', 'bits.ret', 'run.ret')
    calls = [r for r in trace if r.key in names]
    writes = [(lba, n) for op, lba, n in commands(case) if op == 1]
    # The first two setup calls (blank bitmap and header) have traced driver
    # returns but no store continuations. Check those two LR sites statically.
    setup = (0x5253808, 0x525398c)
    image = (WORK/'virt-commit-fileset/kernel.macho').read_bytes()
    for ret in setup:
        capture.branch(image, ret-4, symbols[names[0]]-BASE)
    require(len(calls) == len(writes)*4-2, 'unexpected store write count')
    offset = 0
    for i, (lba, n) in enumerate(writes):
        store_call, driver, driver_ret = calls[offset:offset+3]
        offset += 3
        require([r.key for r in (store_call, driver, driver_ret)] == list(names[:3]) and
                store_call.regs[:2] == ((lba-commit.FIRST)//8, n//8) and driver.regs[1:3] == (lba, n) and
                store_call.regs[2] == driver.regs[3] != 0, 'store and controller request disagree')
        failed = case == 'eio' and lba == 32800
        require(returns(driver, driver_ret, symbols['write.ret']) == (0xfffffff9 if failed else 0), 'wrong driver return')
        if i < 2:
            require(store_call.regs[30] == BASE+setup[i], 'wrong setup write site')
            continue
        # These are opaque filter labels, not page types. The direct data
        # write returns to directReadWrite; commitRun writes the bitmap.
        key = 'run.ret' if lba == commit.FIRST+8 else 'bits.ret'
        store_ret = calls[offset]
        offset += 1
        require(store_ret.key == key and returns(store_call, store_ret, symbols[key]) == int(not failed),
                'wrong store return')
    return len(writes)


def path(case):
    """Full filtered execution sequence between syscall 159 entry and its dispatch return."""
    require(case in CASES, 'unknown unmount')
    healthy = case == 'clean'
    start = ['_unmount', '_VFS_ROOT', '_mac_mount_check_umount', 'mac.ret', '_mount_ref', 'ref.ret', '_safedounmount',
             '_dounmount', '_mount_drop', 'drop.ret', '_VFS_SYNC']
    ioctl = ['_VNOP_IOCTL']
    send = ['_native_ufs_store_write', '_sp11_nvme_write', 'write.ret']

    def request(index):
        issued = healthy or index <= 6
        committed = healthy or index < 6
        return ([data.REQUEST, data.DIRECT] + (send+['bits.ret'])*issued +
                ([capture.RUN]+send+['run.ret', 'commit.b'])*committed + ['direct.ret'])

    f = '_VNOP_FSYNC'
    v = '_vflush'
    sync = request(0)*6+ioctl+request(6)+ioctl+['sync.ret', v, f, f, f, 'flush.ret']
    close = (['_VFS_UNMOUNT', v, v, f, f, v, f, v, f]+ioctl*2+request(7)*5+ioctl+(request(7)+ioctl)*2+
             ['unmount.ret', 'safe.ret', apfs.EVENT, commit.STOP])
    readback = ['_sp11_nvme_flush']+['_sp11_nvme_read']*259+[capture.loss.t.OUT, capture.loss.t.EVENT]
    return start+sync+close+readback*healthy+[commit.EVENT, '_cycle_observe']*2+['stop.ret', 'syscall.ret']


def vfs(trace, case, symbols):
    names = [r.key for r in trace]
    require(names.count('_unmount') == names.count('_safedounmount') == names.count('_dounmount') ==
            names.count('_VFS_UNMOUNT') == names.count(commit.STOP) == 1 and '_mount_iterreset' not in names,
            'missing, repeated or reset detach')
    begin = names.index('_unmount')
    end = names.index('syscall.ret', begin)
    calls = trace[begin:end+1]
    require(names[begin:end+1] == path(case) and names[begin-2:begin] == ['init_receipt', '_unix_syscall'] and
            trace[begin-2].rc == 97 and calls[0].regs[26:28] == (159, 159) and
            names[end+1:end+8] == ['_unix_syscall', '_statfs64', 'syscall.ret', '_unix_syscall', '_getpid',
                                    'syscall.ret', 'init_receipt'] and trace[end+7].rc == 98, 'detach call sequence')
    by_name = {}
    for row in calls:
        by_name.setdefault(row.key, row)
    mount, flags, ctx = by_name['_safedounmount'].regs[:3]
    require(mount and ctx and flags == 0 and by_name['_mac_mount_check_umount'].regs[:2] == (ctx, mount) and
            by_name['_mount_ref'].regs[:2] == by_name['_mount_drop'].regs[:2] == (mount, 0) and
            by_name['_dounmount'].regs[:4] == (mount, 0, 1, ctx) and
            by_name['_VFS_SYNC'].regs[:3] == (mount, 1, ctx) and by_name['_VFS_UNMOUNT'].regs[:3] == (mount, 0, ctx)
            and by_name['_vflush'].regs[:3] == (mount, 0, 0x19), 'not the same referenced mount or flags')
    require([r.regs[2] for r in calls if r.key == '_vflush' and r.regs[0] == mount] == [0x19, 0x11, 0x10, 2, 2] and
            [r.regs[1] for r in calls if r.key == '_VNOP_IOCTL'] == [0x80186416]*7, 'vflush or ioctl sequence')
    codes = {}
    for ret in ('mac.ret', 'ref.ret', 'drop.ret', 'sync.ret', 'flush.ret', 'unmount.ret', 'safe.ret', 'stop.ret'):
        target = capture.CALLS[ret][1]
        code = returns(by_name[target], by_name[ret], symbols[ret])
        if ret not in ('ref.ret', 'drop.ret', 'stop.ret'):  # void calls have no result
            codes[target] = code
    require(returns(by_name['_dounmount'], by_name['safe.ret'], symbols['safe.ret']) == codes['_safedounmount'],
            'wrong safedounmount tail continuation')
    codes['_unmount'] = returns(calls[0], calls[-1], symbols['syscall.ret'])
    require(not any(codes.values()), 'nonzero VFS or unmount return')
    requests = [i for i, r in enumerate(calls) if r.key == data.REQUEST]+[len(calls)]
    results = []
    for i, (page, n) in enumerate(barrier.RANGES+CLOSE):
        group = calls[requests[i]:requests[i+1]]
        req, direct = group[:2]
        ret, = [r for r in group if r.key == 'direct.ret']
        require(req.regs[0] == by_name[data.REQUEST].regs[0] and req.regs[:2] == direct.regs[:2] and
                req.regs[2:4] == (page*8, n*8) and direct.regs[2:4] == (page*4096, n*4096), 'wrong logical page')
        results.append(returns(direct, ret, symbols['direct.ret']))
        if i < 6 or case == 'clean':
            run, = [r for r in group if r.key == capture.RUN]
            done, = [r for r in group if r.key == 'commit.b']
            require(run.regs[2:4] == (page, n) and returns(run, done, symbols['commit.b']) == 1,
                    'wrong overlay publication')
    require(results == ([0]*6+[IO_ERROR]*8 if case == 'eio' else [0]*14) and
            all(not r.rc for r in trace[:begin] if r.key == 'direct.ret') and
            not any(r.key in (data.DIRECT, data.REQUEST, '_sp11_nvme_read', '_sp11_nvme_write', '_sp11_nvme_flush')
                    for r in trace[end:]), 'wrong first error, retry or late I/O')
    return {'vfs_returns': codes, 'direct_returns': results, 'unmount_flags': flags, 'wait_mode': 1,
            'withref': 1, 'detach_rows': len(calls), 'device_ioctls': 7, 'syscall': 159}
