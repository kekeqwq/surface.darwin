"""Trace 593 NVMe completions: 592 wrapper returns and one inlined GPT header read."""
import struct

import apfs
import virt_detach as original
import virt_detach_trace as trace
import virt_feedback_trace as feedback
import virt_late_io as io
from r0 import require
from virt_detach_io import commit, data
from virt_feedback_io import NOTIFY, ticket
from virt_late_io import CASES, FLUSH, READ, RETURNS

WRITE = '_sp11_nvme_write'
FAIL = 0x281
SECTOR = 98304


def groups(case):
    require(case in CASES, 'unknown readback test')
    ops = trace.commands('clean')
    require(len(ops) == 593 and [(i, n) for i, (k, lba, n) in enumerate(ops, 5) if lba <= SECTOR < lba+n]
            == [(296, 16), (597, 16)] and ops[333] == (0, 0, 0) and ops[-1] == (2, SECTOR, 16), 'unexpected scan')
    bus = list(trace.expected_bus('clean'))
    if case == 'late':
        require(bus[-1].endswith('cid 597 cqid 1 dw0 0x0 dw1 0x0 status 0x0'), 'not the last read')
        bus[-1:] = [f"pci_nvme_err_aio cid 597 err 'Input/output error' status {FAIL:#x}",
                    f'pci_nvme_enqueue_req_completion cid 597 cqid 1 dw0 0x0 dw1 0x0 status {FAIL:#x}',
                    f'pci_nvme_err_req_status cid 597 nsid 1 status {FAIL:#x} opc 0x2']
    return ops, bus


def continuations(rows, at):
    """Bind each CID to a caller, not just counts of the return PCs."""
    gpt = ['gpt.first', 'gpt.last']
    order = (gpt + ['inline'] + ['gpt.scan']*32 + ['initial.read']*257 + gpt + ['store.read'] +
             ['write.ret', 'setup.flush']*2 + gpt + ['write.ret']*32 + ['final.flush'] + gpt + ['final.read']*257)
    require(len(at) == len(order) == 593 and at[-1]+1 < len(rows) and
            ['inline' if rows[i].key == '_sp11_nvme_parse_gpt' else rows[i+1].key for i in at] == order,
            'wrong per-CID driver continuation')


def controller(cpu, rows, s, case):
    def pc(k):
        return f' PC={s[k]:016x} '
    early, body = cpu.split(pc(commit.BEGIN))
    ops, bus = groups(case)
    require(apfs.hash_bytes('\n'.join(trace.traffic(early)).encode()) == trace.FIRMWARE and
            early.count(trace.ON) == 1 and trace.OFF not in early and trace.traffic(body) == bus,
            'firmware or controller submission/completion drift')
    require(body.count(trace.OFF) == 2 and body.count(trace.ON) == 1 and
            body.index(pc('_sp11_nvme_init')) < body.index(trace.OFF) < body.index(trace.ON) <
            body.index('pci_nvme_admin_cmd') and body.split(pc(ticket.IN))[0].count('pci_nvme_read ') == 292,
            'wrong takeover or qualification')
    cfg = 'pci_cfg_write nvme 00:03.0 @0x4 <- '
    ram = 'pci_cfg_write pci-testdev 00:05.0 @0x4 <- '
    require([x for x in body.splitlines() if x.startswith((cfg, ram))] == [cfg+'0x407', ram+'0x2', cfg+'0x403'] and
            body.index(ram+'0x2') < body.index(pc(ticket.IN)), 'bad PCI state')
    before, stop = body.split(pc(commit.STOP))
    during, after = stop.split(pc('stop.ret'))
    readback, off, end = during.split(pc(commit.EVENT))
    require(before.count('pci_nvme_write ') == 34 and before.count('pci_nvme_read ') == 297 and
            before.count('pci_nvme_flush_ns ') == 2 and readback.count('pci_nvme_read ') == 259 and
            readback.count('pci_nvme_flush_ns ') == 1 and 'pci_nvme_write ' not in readback and
            readback.index('pci_nvme_flush_ns ') < readback.index('pci_nvme_read ') and
            off.index(trace.OFF) < off.index(cfg+'0x403') and 'pci_nvme_' not in end+after,
            'wrong final Flush, readback or STOP position')
    sections = cpu.split(' PC=')[1:]
    # parse_gpt's header read calls nvme_rw_chunk directly; only its
    # partition scans enter the exported read wrapper in this exact build.
    parse = '_sp11_nvme_parse_gpt'
    img = (io.WORK/'virt-commit-fileset/kernel.macho').read_bytes()
    require(s[parse] == io.BASE+0x5256970 and img[0x5256a34:0x5256a38].hex() == '41008052', 'wrong GPT read')
    io.old.branch(img, 0x5256a44, 0x5256360)
    at = [i for i, r in enumerate(rows) if r.key in (READ, WRITE, FLUSH, parse)]
    continuations(rows, at)
    require(len(sections) == len(rows) and sum(r.key in RETURNS or r.key == 'write.ret' for r in rows) == 592,
            'wrong total number of continuations')
    pos = 8  # four admin submissions and completions, already checked in full above
    ctrl = rows[at[0]].regs[0]
    for cid, (i, (op, lba, n)) in enumerate(zip(at, ops, strict=True), 5):
        entry, ret = rows[i:i+2]
        if cid == 7:
            require((op, lba, n) == (2, 1, 1) and entry.key == parse and entry.regs[0] == ctrl and
                    ret.key == READ and ret.regs[1:3] == (2, 1) and trace.traffic(sections[i]) == bus[pos:pos+4],
                    'wrong inline GPT command or completion')
            pos += 4
            continue
        require(entry.key == (FLUSH, WRITE, READ)[op] and entry.regs[0] == ctrl != 0 and
                (not op or entry.regs[1:3] == (lba, n)) and (ret.key == 'write.ret' if op == 1 else
                 ret.key in RETURNS and RETURNS[ret.key][1] == entry.key), 'mismatched controller request')
        failed = case == 'late' and cid == 597
        count = 3+int(bool(op))+2*failed
        require(trace.traffic(sections[i]) == bus[pos:pos+count] and
                trace.returns(entry, ret, s[ret.key]) == (0xfffffff9 if failed else 0),
                'command or completion outside call or wrong return at CID '+str(cid))
        pos += count
    require(pos == len(bus), 'unaccounted NVMe event')
    require(feedback.io_returns(rows, 'clean', s) == 34, 'not all writes returned successfully')
    return {'commands': len(ops), 'driver_returns': len(at)-1, 'inline_header_cid': 7,
            'submitted_writes': 34, 'completed_writes_ok': 34,
            'flushes': 3, 'reads': 556, 'reads_ok': 556-int(case == 'late'), 'firmware_reads': 136,
            'final_reads': 259, 'final_reads_ok': 259-int(case == 'late'), 'cid296_status': 0, 'cid338_status': 0,
            'cid597_status': FAIL if case == 'late' else 0, 'cid597_signed_w0': -7 if case == 'late' else 0,
            'bus_master_disabled': True, 'controller_stopped': True}


def transitions(rows, case):
    require(case in CASES, 'unrecognized readback outcome')
    failed = case == 'late'
    state = [(1, 1, 0, 292), (2, 3, int(failed), 49), (3, 34, 3, 1)]
    events = feedback.TRANSITIONS['eio' if failed else 'clean']
    indices = [i for i, r in enumerate(rows) if r.key == NOTIFY]
    require(len(indices) == 3 and sum(r.key == commit.EVENT for r in rows) == 3 and
            sum(r.key == '_cycle_observe' for r in rows) == 3, 'missing feedback producer')
    for i, args, expected in zip(indices, state, events, strict=True):
        source, obs, note = rows[i-2:i+1]
        require(source.key == commit.EVENT and obs.key == '_cycle_observe' and source.regs[:4] == obs.regs[:4] == args
                and note.regs[:4] == expected and obs.frame == note.frame and obs.regs[30] == note.regs[30] and
                obs.psr & 0x3df == note.psr & 0x3df == 0x204, 'feedback changed before STOP or from wrong event')
    return [list(v) for v in state]


def vfs(rows, case, s):
    """The late error must occur *after* the filesystem finished and all its requests succeeded."""
    expected = trace.path('clean')
    if case == 'late':
        i = expected.index(ticket.OUT)
        require(expected[i:i+2] == [ticket.OUT, ticket.EVENT], 'wrong clean projection')
        del expected[i:i+2]  # no digest or readback event is expected on a failed terminal read
    projected = [r for r in rows if r.key not in RETURNS and r.key != NOTIFY]
    names = [r.key for r in projected]
    i = names.index('_unmount')
    j = names.index('syscall.ret', i)
    calls = projected[i:j+1]
    require(names[i:j+1] == expected and projected[i-2].key == 'init_receipt' and projected[i-2].rc == 97 and
            names[i-1] == '_unix_syscall' and calls[0].regs[26:28] == (159, 159) and
            names[j+1:j+8] == ['_unix_syscall', '_statfs64', 'syscall.ret', '_unix_syscall', '_getpid',
                               'syscall.ret', 'init_receipt'] and projected[j+7].rc == 98 and
            all(names.count(k) == 1 for k in ('_unmount', '_safedounmount', '_dounmount', '_VFS_UNMOUNT', commit.STOP))
            and '_mount_iterreset' not in names, 'wrong VFS or post-detach path')
    by = {}
    for row in calls:
        by.setdefault(row.key, row)
    mount, flags, ctx = by['_safedounmount'].regs[:3]
    require(mount and ctx and not flags and by['_mac_mount_check_umount'].regs[:2] == (ctx, mount) and
            by['_mount_ref'].regs[:2] == by['_mount_drop'].regs[:2] == (mount, 0) and
            by['_dounmount'].regs[:4] == (mount, 0, 1, ctx) and by['_VFS_SYNC'].regs[:3] == (mount, 1, ctx) and
            by['_VFS_UNMOUNT'].regs[:3] == (mount, 0, ctx) and by['_vflush'].regs[:3] == (mount, 0, 0x19) and
            [r.regs[2] for r in calls if r.key == '_vflush' and r.regs[0] == mount] == [0x19, 0x11, 0x10, 2, 2] and
            [r.regs[1] for r in calls if r.key == '_VNOP_IOCTL'] == [0x80186416]*7, 'changed mount or flags')
    codes = {}
    for name in ('mac.ret', 'ref.ret', 'drop.ret', 'sync.ret', 'flush.ret', 'unmount.ret', 'safe.ret', 'stop.ret'):
        target = io.old.CALLS[name][1]
        rc = trace.returns(by[target], by[name], s[name])
        if name not in ('ref.ret', 'drop.ret', 'stop.ret'):
            codes[target] = rc
    codes['_unmount'] = trace.returns(calls[0], calls[-1], s['syscall.ret'])
    require(not any(codes.values()) and not trace.returns(by['_dounmount'], by['safe.ret'], s['safe.ret']),
            'unexpected VFS error')
    requests = [n for n, r in enumerate(calls) if r.key == data.REQUEST]+[len(calls)]
    for index, (page, n) in enumerate(original.barrier.RANGES+trace.CLOSE):
        part = calls[requests[index]:requests[index+1]]
        req, direct = part[:2]
        hit = {r.key: r for r in part}
        run = hit[io.old.RUN]
        require(req.regs[:2] == direct.regs[:2] and req.regs[2:4] == (page*8, n*8) and
                direct.regs[2:4] == (page*4096, n*4096) and run.regs[2:4] == (page, n) and
                trace.returns(run, hit['commit.b'], s['commit.b']) == 1 and
                trace.returns(direct, hit['direct.ret'], s['direct.ret']) == 0, 'failed data or bitmap publication')
    require(len(requests) == 15 and not any(r.rc for r in projected if r.key == 'direct.ret') and
            not set(names[j:]).intersection((data.REQUEST, data.DIRECT, READ, WRITE, FLUSH)), 'early error or late I/O')
    return {'vfs_returns': codes, 'unmount_flags': flags, 'direct_returns': [0]*14, 'wait_mode': 1,
            'withref': 1, 'syscall': 159, 'vfs_projection': len(calls)}


def lifecycle(cpu, rows, s, case, before, after):
    good = case == 'control'
    names = [r.key for r in rows]
    forbidden = (ticket.FINISH, '_cycle_action', '_cycle_invoke', '_reboot', '_panic', '_panic_with_options',
                 '_panic_trap_to_debugger', '_load_dylinker', '_cs_invalid_page', '_native_ufs_store_write_cached',
                 '_sp11_nvme_probe_ecam', '_vfs_unmountall')
    require(not set(names).intersection(forbidden) and 'virtio_blk_handle_write' not in cpu and 'qemu_system_' not in cpu
            and [int(m[1], 16) for m in ticket.power.PSCI.finditer(cpu)] ==
            [0x80000000, 0x84000050, 0x84000000, 0x8400000a, 0x8400000a] and cpu.count('arm_psci_call') == 5,
            'panic, publication, power or unaccounted write')
    path = ['_load_init_program', apfs.MOUNT, commit.BEGIN, '_sp11_nvme_init', '_sp11_nvme_parse_gpt', ticket.IN,
            ticket.EVENT, commit.FENCE, apfs.SEED, data.ATTACH, apfs.MODE, '_native_ufs_store_open', '_mount',
            '_vnode_setasfirmlink', '_vnode_setasfirmlink', '_cycle_install', '_load_init_program_at_path',
            '_unmount', commit.STOP, 'final.flush']+['final.read']*257+[ticket.OUT, ticket.EVENT]*good+['stop.ret']
    watch = {*path, ticket.OUT}
    tickets = data.records(cpu, s, ticket.EVENT)
    require([name for name in names if name in watch] == path and
            data.records(cpu, s, ticket.IN) == [struct.unpack('<4Q', ticket.window(before))] and
            data.records(cpu, s, ticket.OUT) == [struct.unpack('<4Q', ticket.window(after))]*good and
            tickets == [(1, 0, 1, 292)]+[(2, 0, 8194, 556)]*good and
            [r[1:] for r in data.records(cpu, s, commit.FENCE)] == [(7, 0, 1)] and
            [r[0] for r in data.records(cpu, s, '_native_ufs_store_open')] == [commit.BLOCKS], 'wrong handoff or fence')
    require(data.records(cpu, s, apfs.EVENT) == [(1, 0, 0, 0), (2, 144, 144, 1), (3, io.c2.MD_SIZE, commit.SIZE, 1),
            (4, 1, 1, 1), (10, 1, 1, 0), (5, 1, 1, 0), (6, 0, 0, 1), (7, 1, 1, 1), (8, 0, 1, 0), (9, 0, 0, 3),
            (11, 0, 0, 0), (12, 0, 0, 0)], 'APFS state or RamBlock error')
    parts = cpu.split(f' PC={s[apfs.EVENT]:016x} ')
    apfs.marker_io(parts[8], parts[9], s, True)
    commit.marker_transfer(parts[8], {165}, True)
    drive, = data.records(cpu, s, apfs.RAM)
    require([r[0] for r in data.records(cpu, s, data.ATTACH)] == [drive[0]] and
            all(r[0] == drive[0] and 0 < r[3] <= commit.SIZE//512-r[2] for r in data.records(cpu, s, data.REQUEST)),
            'wrong RamBlock request')
    return {'ticket_events': [list(v) for v in tickets], 'out_digest': good, 'successor_published': False,
            'ramblock_errors': 0, 'store_events': transitions(rows, case)}
