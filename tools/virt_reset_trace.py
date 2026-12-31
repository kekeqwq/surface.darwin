"""Prove storage, VFS, and the pre-RESET state independently of the power outcome."""
import re
import struct

import apfs
import virt_detach as old
import virt_detach_trace as trace
import virt_late_trace as late
import virt_reset_io as io
from r0 import require
from virt_detach_io import commit, data, guest, rng, store
from virt_reset_io import CASES
from virt_ticket_loss import power
from virt_ticket_loss import t as ticket

STATES = old.STATES | {'late': [[1, 1, 0, 292], [2, 3, 1, 49], [3, 34, 3, 1]]}
TICKETS = old.TICKETS | {'late': old.TICKETS['eio']}
READ, FLUSH = io.last.READ, io.last.FLUSH
ARM = 'pci_cfg_write pci-testdev 00:05.0 @0x4 <- '
CTRL = 'pci_cfg_write nvme 00:03.0 @0x4 <- '


def serial(raw, case, token):
    log = raw.decode('ascii', 'replace').replace('\r', '')
    stop = re.search(r'qemu-system-aarch64: terminating on signal 15 from pid [1-9][0-9]* \(<unknown process>\)\n\Z', log)
    require(case in CASES and log.count('terminating on signal') == int(bool(stop)) == int(case != 'clean') and
            log.count('TCG-TICKET:') == log.count('UEFI firmware (version ') == 1 and
            'TCG-TICKET: generation 0\nTCG-RNG:' in log, 'wrong VM termination or firmware reentry')
    if stop:
        log = log[:stop.start()]
    before = power.check_serial(log, 'create', rolling=True)
    ticks = store.console(before, 'create', token)
    user, detach = before.split('disk1s1 unmounting volume TCGData, requested by: launchd.denali (pid 1)')
    during, done = detach.split('numMountedAPFSVolumes 0')
    read_error = 'qemu-system-aarch64: aio failed: Input/output error\n'
    require(log.count('aio failed:') == int(case != 'clean') and log.count('I/O error') == 8*(case == 'eio') and
            user.count(io.fault.DIAGNOSTIC) == int(case == 'eio') and during.count('disk1: I/O error.\n') ==
            7*(case == 'eio') and done.count(read_error) == int(case == 'late') and
            (case != 'late' or done.index(read_error) < done.index('scratch unmounted; md0 visible')),
            'wrong phase of failure')
    return before, ticks


def check_driver(cpu, rows, s, case):
    def pc(key):
        return f' PC={s[key]:016x} '
    early, body = cpu.split(pc(commit.BEGIN))
    if case != 'late':
        result = old.controller(cpu, s, case)
        ops = trace.commands(case)
        bus = list(trace.expected_bus(case))
    else:
        ops, bus = late.groups('late')
        require(apfs.hash_bytes('\n'.join(trace.traffic(early)).encode()) == trace.FIRMWARE and
                trace.traffic(body) == bus and early.count(trace.ON) == body.count(trace.ON) == 1 and
                trace.OFF not in early and body.count(trace.OFF) == 2 and body.index(pc('_sp11_nvme_init')) <
                body.index(trace.OFF) < body.index(trace.ON) < body.index('pci_nvme_admin_cmd') and
                body.split(pc(ticket.IN))[0].count('pci_nvme_read ') == 292, 'bad takeover or last-read error')
        require([line for line in body.splitlines() if line.startswith((CTRL, ARM))] ==
                [CTRL+'0x407', ARM+'0x2', CTRL+'0x403'] and body.index(ARM+'0x2') < body.index(pc(ticket.IN)),
                'wrong PCI enable state')
        before, stop = body.split(pc(commit.STOP))
        scan, off, end = stop.split(pc(commit.EVENT))
        require(before.count('pci_nvme_write ') == 34 and before.count('pci_nvme_read ') == 297 and
                before.count('pci_nvme_flush_ns ') == 2 and scan.count('pci_nvme_read ') == 259 and
                scan.count('pci_nvme_flush_ns ') == 1 and scan.index('pci_nvme_flush_ns ') < scan.index('pci_nvme_read ')
                and off.index(trace.OFF) < off.index(CTRL+'0x403') and 'pci_nvme_' not in end,
                'wrong readback, STOP or command after quiescence')
        result = {'commands': len(ops), 'submitted_writes': 34, 'completed_writes_ok': 34, 'reads': 556, 'flushes': 3,
                  'firmware_reads': 136, 'cid322_status': 0, 'final_readback': 259, 'bus_master_disabled': True}
    sections = cpu.split(' PC=')[1:]
    keys = [r.key for r in rows]
    at = [i for i, name in enumerate(keys) if name in (READ, FLUSH, late.WRITE, '_sp11_nvme_parse_gpt')]
    require(len(at) == len(ops) and len(rows) == len(sections) and keys.count('final.read') == 257*(case != 'eio')
            and keys.count('final.flush') == int(case != 'eio'), 'missing driver or continuation')
    pos = 8
    ctrl = rows[at[0]].regs[0]
    for cid, (i, (op, lba, n)) in enumerate(zip(at, ops, strict=True), 5):
        r, nxt = rows[i:i+2]
        failed = (case, cid) in (('eio', 322), ('late', 597))
        count = 3+int(bool(op))+2*failed
        require(trace.traffic(sections[i]) == bus[pos:pos+count] and r.regs[0] == ctrl != 0,
                'misplaced submission or completion: '+str(cid))
        pos += count
        if cid == 7:
            require(r.key == '_sp11_nvme_parse_gpt' and (op, lba, n) == (2, 1, 1) and nxt.key == READ and
                    nxt.regs[1:3] == (2, 1), 'not the inlined GPT read')
            continue
        require(r.key == (FLUSH, late.WRITE, READ)[op] and (not op or r.regs[1:3] == (lba, n)), 'driver geometry')
        if op == 1 or cid == 338 or cid >= 341:
            expected = 'write.ret' if op == 1 else 'final.flush' if cid == 338 else 'final.read'
            require(nxt.key == expected and trace.returns(r, nxt, s[expected]) == (0xfffffff9 if failed else 0),
                    'wrong driver result: '+str(cid))
    require(pos == len(bus) and trace.io_returns(rows, 'eio' if case == 'eio' else 'clean', s) == result['submitted_writes'],
            'unaccounted command or bad write')
    return result | {'cid597_status': {'eio': None, 'clean': 0, 'late': 0x281}[case],
                     'failed_driver_w0_signed': None if case == 'clean' else -7}


def late_state(cpu, observed, rec, before):
    report, s, _ = rec['inputs']
    require(report['store_claim'] == ticket.window(before).hex() and ticket.CREATE in report['args'] and
            not set(observed).intersection((ticket.OUT, ticket.FINISH, '_cycle_action', '_cycle_invoke', '_reboot',
                '_vfs_unmountall', '_native_ufs_store_write_cached', '_sp11_nvme_probe_ecam')), 'unsafe late fault')
    boot = ['_load_init_program', apfs.MOUNT, commit.BEGIN, '_sp11_nvme_init', '_sp11_nvme_parse_gpt', ticket.IN,
            ticket.EVENT, commit.FENCE, apfs.SEED, data.ATTACH, apfs.MODE, '_native_ufs_store_open', '_mount',
            '_vnode_setasfirmlink', '_vnode_setasfirmlink', '_cycle_install', '_load_init_program_at_path',
            '_unmount', commit.STOP, 'final.flush']+['final.read']*257+['stop.ret']
    watch = {s[k]: k for k in boot}
    require([watch[pc] for b in cpu.split(' PC=')[1:] if (pc := int(b[:16], 16)) in watch] == boot and
            data.records(cpu, s, ticket.IN) == [struct.unpack('<4Q', ticket.window(before))] and
            [x[1:] for x in data.records(cpu, s, commit.FENCE)] == [(7, 0, 1)] and
            [x[0] for x in data.records(cpu, s, '_native_ufs_store_open')] == [commit.BLOCKS], 'bad gate or startup')
    states = [list(x) for x in data.records(cpu, s, commit.EVENT)]
    events = [list(x) for x in data.records(cpu, s, ticket.EVENT)]
    require(states == STATES['late'] == [list(x) for x in data.records(cpu, s, '_cycle_observe')] and
            events == TICKETS['late'] and data.records(cpu, s, apfs.EVENT) == [
                (1, 0, 0, 0), (2, 144, 144, 1), (3, io.c2.MD_SIZE, commit.SIZE, 1), (4, 1, 1, 1), (10, 1, 1, 0),
                (5, 1, 1, 0), (6, 0, 0, 1), (7, 1, 1, 1), (8, 0, 1, 0), (9, 0, 0, 3), (11, 0, 0, 0), (12, 0, 0, 0)],
            'unexpected RamBlock or ticket outcome')
    parts = cpu.split(f' PC={s[apfs.EVENT]:016x} ')
    apfs.marker_io(parts[8], parts[9], s, True)
    commit.marker_transfer(parts[8], {165}, True)
    drive, = data.records(cpu, s, apfs.RAM)
    require([x[0] for x in data.records(cpu, s, data.ATTACH)] == [drive[0]] and
            all(x[0] == drive[0] and 0 < x[3] <= commit.SIZE//512-x[2] for x in data.records(cpu, s, data.REQUEST)),
            'RamBlock bounds or identity')
    return {'store_events': states, 'ticket_events': events, 'ramblock_errors': 0, 'controller_stopped': True,
            'successor_published': False}


def storage(d, case, token, rec, head):
    """Stop immediately before PID 1's reboot receipt; check the full global shutdown separately."""
    log, ticks = serial((d/'serial.log').read_bytes(), case, token)
    report, s, pcs = rec['inputs']
    observed = guest.trace.verify_startup(log, head, report, s, guest.INIT, True)
    entropy = rng.check_boot(log, head, report, s, ticket=True)
    all_rows = trace.rows(head, s, pcs)
    bus = check_driver(head, all_rows, s, case)
    rows = [r for r in all_rows if r.key not in ('final.read', 'final.flush')]
    before, after = commit.fresh(), store.read_snapshot(d/'snapshot.zlib')
    if case == 'late':
        vfs = late.vfs(rows, case, s)
        state = late_state(head, observed, rec, before)
    else:
        vfs = trace.vfs(rows, case, s)
        state = old.qualification(head, observed, rec, case, before, after)
    require(state.pop('successor_published') is False, 'premature publication')
    state['ticket_before_request'] = state.pop('ticket_events')
    graph = trace.medium('eio' if case == 'eio' else 'clean', token, before, after)
    return bus | vfs | graph | state | old.users(head, s, pcs, token, ticks, rows) | {'rng': entropy}
