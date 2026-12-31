"""Bind the third Flush to the ticket driver's return, then inspect the real restart callback."""
import re
import struct

import apfs
import virt_detach as detach
import virt_detach_trace as trace
import virt_flush_detach as boundary
import virt_flush_restart_io as io
import virt_flush_trace as flush
import virt_late_trace as late
import virt_reset_power as gate
import virt_reset_trace as reset
from r0 import require
from virt_detach_io import commit, data, guest, rng, store
from virt_reset_trace import power, ticket

RETURNS = frozenset(io.EXTRA) | {'final.flush', 'final.read'}


def serial(raw, case, token):
    require(case in io.CASES, 'unknown restart arm')
    log = raw.decode('ascii', 'replace').replace('\r', '')
    stop = re.search(r'qemu-system-aarch64: terminating on signal 15 from pid [1-9][0-9]* \(<unknown process>\)\n\Z', log)
    require(bool(stop) == (case == 'flush') and log.count('qemu-system-aarch64:') == int(bool(stop)) and
            log.count('TCG-TICKET:') == log.count('UEFI firmware (version ') == 1 and
            'TCG-TICKET: generation 0\nTCG-RNG:' in log and 'aio failed:' not in log and 'I/O error' not in log and
            'persistence NOT confirmed' not in log and 'store: ' not in log, 'wrong guest, diagnostic or termination')
    before = power.check_serial(log[:stop.start()] if stop else log, 'create', rolling=True)
    ticks = store.console(before, 'create', token)
    require(before.count('numMountedAPFSVolumes 0)\nscratch unmounted; md0 visible\n') == 1 and
            before.count('saved: 4096 bytes, fsync and rename OK\n') == 1, 'not the original ticket console')
    return before, ticks


def healthy_returns(cpu, rows, s, ops, bus):
    # The old reset filter only covered writes and the last verification sweep.
    # Bind the six additional return PCs to every individual setup read and Flush too.
    entries = [i for i, row in enumerate(rows) if row.key in (flush.PARSE, late.READ, late.WRITE, late.FLUSH)]
    late.continuations(rows, entries)
    sections = cpu.split(' PC=')[1:]
    require(len(sections) == len(rows) and sum(r.key in RETURNS or r.key == 'write.ret' for r in rows) == 592,
            'missing driver continuation')
    ctrl = rows[entries[0]].regs[0]
    pos = 8
    for cid, (i, (op, lba, n)) in enumerate(zip(entries, ops, strict=True), 5):
        start, end = rows[i:i+2]
        count = 3+int(bool(op))
        require(start.regs[0] == ctrl != 0 and trace.traffic(sections[i]) == bus[pos:pos+count],
                'completion outside ticket driver: '+str(cid))
        pos += count
        if cid == 7:
            require(start.key == flush.PARSE and (op, lba, n) == (2, 1, 1) and end.key == late.READ and
                    end.regs[1:3] == (2, 1), 'different inlined GPT read')
            continue
        require(start.key == (late.FLUSH, late.WRITE, late.READ)[op] and (not op or start.regs[1:3] == (lba, n))
                and trace.returns(start, end, s[end.key]) == 0, 'wrong ticket driver return: '+str(cid))
    require(pos == len(bus), 'unaccounted traffic')


def controller(cpu, rows, s, case):
    def pc(k):
        return f' PC={s[k]:016x} '
    require(case in io.CASES and all(s[k] == io.BASE+v[0] for k, v in io.EXTRA.items()) and
            all(s[k] == io.BASE+v for k, v in io.reset.POINTS.items()), 'not the ticket return sites')
    good = case == 'clean'
    ops, bus = late.groups('control') if good else flush.groups()
    early, body = cpu.split(pc(commit.BEGIN))
    require(apfs.hash_bytes('\n'.join(trace.traffic(early)).encode()) == trace.FIRMWARE and
            trace.traffic(body) == bus and early.count(trace.ON) == body.count(trace.ON) == 1 and
            trace.OFF not in early and body.count(trace.OFF) == 2 and body.index(pc('_sp11_nvme_init')) <
            body.index(trace.OFF) < body.index(trace.ON) < body.index('pci_nvme_admin_cmd') and
            body.split(pc(ticket.IN))[0].count('pci_nvme_read ') == 292, 'wrong controller takeover or completion')
    require([r for r in early.splitlines() if r.startswith(reset.ARM)][-2:] == [reset.ARM+'0x2', reset.ARM+'0x0'] and
            [r for r in body.splitlines() if r.startswith((reset.ARM, reset.CTRL))] ==
            [reset.CTRL+'0x407', reset.ARM+'0x2', reset.CTRL+'0x403'] and body.index(reset.ARM+'0x2') <
            body.index(pc(ticket.IN)), 'bad test RAM or NVMe PCI decode')
    pre, unmount = body.split(pc('_unmount'))
    sync = unmount.split(pc('_VFS_SYNC'))[1].split(pc('sync.ret'))[0]
    remove = unmount.split(pc('_VFS_UNMOUNT'))[1].split(pc('unmount.ret'))[0]
    stop, after = unmount.split(pc(commit.STOP))[1].split(pc('stop.ret'))
    scan, off, end = stop.split(pc(commit.EVENT))
    require([(v.count('pci_nvme_write '), v.count('pci_nvme_read '), v.count('pci_nvme_flush_ns '))
             for v in (pre, sync, remove, scan)] == [(6, 297, 2), (14, 0, 0), (14, 0, 0), (0, 259*good, 1)] and
            'pci_nvme_write cid 322 ' in sync and not trace.traffic(off) and 'pci_nvme_' not in end+after and
            off.index(trace.OFF) < off.index(reset.CTRL+'0x403') and scan.index(pc(late.FLUSH)) <
            scan.index(flush.TERMINAL[0]) < scan.index(pc('final.flush')), 'wrong STOP ordering or post-stop I/O')
    if good:
        require(scan.index(pc('final.flush')) < scan.index('pci_nvme_read ') < scan.index(pc(ticket.OUT)),
                'readback before Flush or digest before verification')
        healthy_returns(cpu, rows, s, ops, bus)
    else:
        require(trace.traffic(scan) == flush.TERMINAL and scan.index(flush.TERMINAL[-1]) < scan.index(pc('final.flush'))
                and pc(ticket.OUT) not in cpu and pc('final.read') not in cpu, 'failed Flush followed by readback')
        # Only the logical names are shared; s and the branch checks come from the ticket collection.
        flush.associate(cpu, rows, s, ops, bus)
    require(trace.io_returns(rows, 'clean', s) == 34, 'not 34 successful writes')
    return {'commands': len(ops), 'driver_returns': len(ops)-1, 'inline_header_cid': 7, 'firmware_reads': 136,
            'reads': sum(op == 2 for op, _, _ in ops), 'submitted_writes': 34, 'completed_writes_ok': 34,
            'flushes': 3, 'flushes_ok': 2+good, 'cid322_status': 0, 'cid338_status': 0 if good else flush.FAIL,
            'cid338_signed_w0': 0 if good else -7, 'cid597_status': 0 if good else None, 'final_readback': 259*good,
            'controller_stopped': True, 'bus_master_disabled': True}


def failed_state(cpu, rows, rec, before):
    report, s, _ = rec['inputs']
    names = [r.key for r in rows]
    order = ['_load_init_program', apfs.MOUNT, commit.BEGIN, '_sp11_nvme_init', flush.PARSE, ticket.IN, ticket.EVENT,
             commit.FENCE, apfs.SEED, data.ATTACH, apfs.MODE, '_native_ufs_store_open', '_mount', '_vnode_setasfirmlink',
             '_vnode_setasfirmlink', '_cycle_install', '_load_init_program_at_path', '_unmount', commit.STOP,
             'final.flush', 'stop.ret']
    require(report['store_claim'] == ticket.window(before).hex() and ticket.CREATE in report['args'] and
            [k for k in names if k in order] == order and not set(names).intersection((ticket.OUT, ticket.FINISH,
                '_native_ufs_store_write_cached', '_sp11_nvme_probe_ecam', '_cycle_invoke', '_vfs_unmountall')) and
            data.records(cpu, s, ticket.IN) == [struct.unpack('<4Q', ticket.window(before))] and
            data.records(cpu, s, ticket.EVENT) == boundary.TICKETS and
            [r[1:] for r in data.records(cpu, s, commit.FENCE)] == [(7, 0, 1)] and
            [r[0] for r in data.records(cpu, s, '_native_ufs_store_open')] == [commit.BLOCKS], 'wrong initial authority')
    events = [i for i, r in enumerate(rows) if r.key == commit.EVENT]
    require(len(events) == names.count('_cycle_observe') == 3 and events[1] == names.index('final.flush')+1 and
            events[2] == events[1]+2 and events[2]+2 == names.index('stop.ret') and
            rows[events[1]-1].rc == 0xfffffff9, 'wrong return or failure event order')
    for i, args in zip(events, boundary.STATE, strict=True):
        event, obs = rows[i:i+2]
        require(obs.key == '_cycle_observe' and obs.regs[:4] == event.regs[:4] == args,
                'commit observer did not receive the Flush failure')
    require(data.records(cpu, s, apfs.EVENT) == [(1, 0, 0, 0), (2, 144, 144, 1), (3, io.c2.MD_SIZE, commit.SIZE, 1),
            (4, 1, 1, 1), (10, 1, 1, 0), (5, 1, 1, 0), (6, 0, 0, 1), (7, 1, 1, 1), (8, 0, 1, 0), (9, 0, 0, 3),
            (11, 0, 0, 0), (12, 0, 0, 0)], 'changed APFS or RamBlock result')
    parts = cpu.split(f' PC={s[apfs.EVENT]:016x} ')
    apfs.marker_io(parts[8], parts[9], s, True)
    commit.marker_transfer(parts[8], {165}, True)
    drive, = data.records(cpu, s, apfs.RAM)
    require([r[0] for r in data.records(cpu, s, data.ATTACH)] == [drive[0]] and
            all(r[0] == drive[0] and 0 < r[3] <= commit.SIZE//512-r[2] for r in data.records(cpu, s, data.REQUEST)),
            'wrong RamBlock identity or geometry')
    return {'store_events': [list(v) for v in boundary.STATE], 'ticket_events': [list(v) for v in boundary.TICKETS],
            'ramblock_errors': 0, 'successor_published': False}


def storage(d, case, token, rec, head):
    log, ticks = serial((d/'serial.log').read_bytes(), case, token)
    report, s, pcs = rec['inputs']
    observed = guest.trace.verify_startup(log, head, report, s, guest.INIT, True)
    entropy = rng.check_boot(log, head, report, s, ticket=True)
    rows = trace.rows(head, s, pcs)
    bus = controller(head, rows, s, case)
    before, after = commit.fresh(), store.read_snapshot(d/'snapshot.zlib')
    projected = [r for r in rows if r.key not in RETURNS]
    if case == 'flush':
        state = failed_state(head, rows, rec, before)
        vfs = boundary.vfs(rows, s)
    else:
        state = detach.qualification(head, observed, rec, 'clean', before, after)
        vfs = trace.vfs(projected, 'clean', s)
        vfs['vfs_projection'] = vfs.pop('detach_rows')
    require(state.pop('successor_published') is False, 'ticket finalized before reboot')
    state['ticket_before_request'] = state.pop('ticket_events')
    # Same completed writes; this checks the snapshot, not the controller readback or a cold mount.
    graph = trace.medium('clean', token, before, after)
    user = detach.users(head, s, pcs, token, ticks, projected)
    return bus | vfs | graph | state | user | {'rng': entropy}


def inspect(d, case, token, rec):
    require(case in io.CASES, 'unexpected reboot case')
    _, s, pcs = rec['inputs']
    raw = (d/'cpu.log').read_text()
    cpu = detach.block.unique_entries(raw)
    head, tail = gate.boundaries(cpu, s, pcs)
    volume = storage(d, case, token, rec, head)
    rows = trace.rows(cpu, s, pcs)
    split, = [i for i, r in enumerate(rows) if r.key == 'init_receipt' and r.rc == 101]
    mount, = [r.regs[0] for r in rows if r.key == '_safedounmount']
    closing = rows[split:]
    shutdown = gate.shutdown(closing, mount)
    # 'late' is just the existing zero-RamBlock / not-ready branch shape. None of the previous
    # EIO records, startup, driver completions, control outputs or callback values are spliced in.
    shape = 'clean' if case == 'clean' else 'late'
    spins = gate.spin_records(raw, s[gate.SPIN], shape)
    branch = gate.gate(closing, s, shape)
    signals = gate.signals(cpu, tail, s, shape)
    publication = gate.publication(cpu, tail, s, shape)
    require(branch['ram_failures_at_gate'] == volume['ramblock_errors'] == 0 and split == head.count(' PC=') and
            [r.rc for r in closing if r.key in ('flush.ret', 'unmount.ret')] == [0]*4 and
            not {r.key for r in closing}.intersection(RETURNS | {late.READ, late.WRITE, late.FLUSH, flush.PARSE}) and
            all(r.key not in io.reset.POINTS or r.key in RETURNS for r in rows[:split]), 'bad restart boundary')
    el0 = volume.pop('el0')
    return volume | shutdown | branch | signals | publication | {
        'raw_spin_entries': spins, 'cpu_rows': len(rows), 'el0_before_request': el0,
        'second_firmware_boot': False, 'guest_reboot_completed': False}
