"""Rebuild and audit both private unmount guests; never execute a saved command."""
import json
import os
import re
import struct
import tempfile
from pathlib import Path

import apfs
import virt_barrier as barrier
import virt_detach_io as capture
import virt_detach_trace as trace
import virt_ticket as ticket
from r0 import require, sha
from virt_detach_io import CASES, WORK, commit, data, guest, rng, store
from virt_ticket import block, power

STATES = {'eio': [[1, 1, 0, 292], [2, 5, 1, 27], [3, 18, 2, 1]],
          'clean': [[1, 1, 0, 292], [2, 3, 0, 49], [3, 34, 3, 1]]}
TICKETS = {'eio': [[1, 0, 1, 292]], 'clean': [[1, 0, 1, 292], [2, 0, 8194, 556]]}


def files(d, names):
    require(d.resolve() == d and d.is_dir() and d.stat().st_uid == os.getuid() and d.stat().st_mode & 0o777 == 0o700
            and {p.name for p in d.iterdir()} == set(names), 'unexpected ledger contents')
    for name in names:
        p = d/name
        require(p.resolve() == p and p.is_file() and p.stat().st_nlink == 1 and p.stat().st_uid == os.getuid()
                and p.stat().st_mode & 0o777 == 0o600 and p.stat().st_size < capture.LIMIT, 'wrong private file: '+name)
    return {k: sha(d/k) for k in names}


def serial(raw, case, token):
    log = raw.decode('ascii', 'replace').replace('\r', '')
    stop = re.search(r'qemu-system-aarch64: terminating on signal 15 from pid [1-9][0-9]* \(<unknown process>\)\n\Z', log)
    require(case in CASES and stop and log.count('terminating on signal') == 1 and log.count('TCG-TICKET:') == 1 and
            log.count('UEFI firmware (version ') == 1 and 'TCG-TICKET: generation 0\nTCG-RNG:' in log and
            'power: normal' not in log, 'not a single host-stopped guest')
    log = log[:stop.start()]
    ticks = store.console(log, 'create', token)
    before, unmount = log.split('disk1s1 unmounting volume TCGData, requested by: launchd.denali (pid 1)')
    require(log.count('aio failed:') == int(case == 'eio') and log.count('I/O error') == 8*(case == 'eio') and
            before.count(capture.fault.DIAGNOSTIC) == int(case == 'eio') and
            unmount.count('disk1: I/O error.\n') == 7*(case == 'eio') and
            log.count('numMountedAPFSVolumes 0') == 1, 'unexpected number or phase of storage errors')
    return log, ticks


def qualification(cpu, observed, rec, case, before, after):
    report, s, _ = rec['inputs']
    healthy = case == 'clean'
    require(case in CASES and report['store_claim'] == ticket.window(commit.fresh()).hex() and
            ticket.CREATE in report['args'] and 'virtio_blk_handle_write' not in cpu and 'qemu_system_' not in cpu and
            not set(observed).intersection((ticket.FINISH, '_cycle_action', '_cycle_invoke', '_reboot', '_panic',
                '_panic_with_options', '_panic_trap_to_debugger', '_load_dylinker', '_cs_invalid_page',
                '_native_ufs_store_write_cached', '_sp11_nvme_probe_ecam', '_vfs_unmountall')),
            'wrong store claim, reboot, panic, publication or unmonitored write')
    calls = [int(m[1], 16) for m in power.PSCI.finditer(cpu)]
    require(calls == [0x80000000, 0x84000050, 0x84000000, 0x8400000a, 0x8400000a] and
            cpu.count('arm_psci_call') == len(calls), 'unexpected power request')
    boot = ['_load_init_program', apfs.MOUNT, commit.BEGIN, '_sp11_nvme_init', '_sp11_nvme_parse_gpt', ticket.IN,
            ticket.EVENT, commit.FENCE, apfs.SEED, data.ATTACH, apfs.MODE, '_native_ufs_store_open', '_mount',
            '_vnode_setasfirmlink', '_vnode_setasfirmlink', '_cycle_install', '_load_init_program_at_path',
            '_unmount', commit.STOP]+[ticket.OUT, ticket.EVENT]*healthy
    watch = {s[k]: k for k in [*boot, ticket.OUT]}
    require([watch[pc] for b in cpu.split(' PC=')[1:] if (pc := int(b[:16], 16)) in watch] == boot,
            'wrong ticket, mount or stop order')
    require(data.records(cpu, s, ticket.IN) == [struct.unpack('<4Q', ticket.window(before))] and
            [r[1:] for r in data.records(cpu, s, commit.FENCE)] == [(7, 0, 1)] and
            [r[0] for r in data.records(cpu, s, '_native_ufs_store_open')] == [commit.BLOCKS], 'bad initial authorization')
    state = [list(v) for v in data.records(cpu, s, commit.EVENT)]
    tickets = [list(v) for v in data.records(cpu, s, ticket.EVENT)]
    require(state == STATES[case] == [list(v) for v in data.records(cpu, s, '_cycle_observe')] and
            tickets == TICKETS[case], 'controller, power observer or handoff drift')
    if healthy:
        # The old ticket trace has no CC.EN events. Only the final, separately
        # checked controller-disable line may follow OUT; never drop an I/O.
        prefix, stopped = cpu.split(f' PC={s[ticket.OUT]:016x} ')
        require([line+'\n' for line in stopped.splitlines() if 'pci_nvme_' in line] == [trace.OFF],
                'unexpected event after readback')
        ticket.transfer(prefix+f' PC={s[ticket.OUT]:016x} '+stopped.replace(trace.OFF, '', 1), s, before, after,
                        0, terminal=False)
    apfs_events = data.records(cpu, s, apfs.EVENT)
    require(apfs_events == [(1, 0, 0, 0), (2, 144, 144, 1), (3, capture.c2.MD_SIZE, commit.SIZE, 1), (4, 1, 1, 1),
            (10, 1, 1, 0), (5, 1, 1, 0), (6, 0, 0, 1), (7, 1, 1, 1), (8, 0, 1, 0), (9, 0, 0, 3), (11, 0, 0, 0),
            (12, 0, 0, 8*(not healthy))], 'mount state or cumulative RamBlock errors')
    parts = cpu.split(f' PC={s[apfs.EVENT]:016x} ')
    apfs.marker_io(parts[8], parts[9], s, True)
    commit.marker_transfer(parts[8], {165}, True)
    drive, = data.records(cpu, s, apfs.RAM)
    require([r[0] for r in data.records(cpu, s, data.ATTACH)] == [drive[0]] and
            all(r[0] == drive[0] and 0 < r[3] <= commit.SIZE//512-r[2] for r in data.records(cpu, s, data.REQUEST)),
            'wrong disk or out-of-range RamBlock request')
    return {'store_events': state, 'ticket_events': tickets, 'ramblock_errors': apfs_events[-1][-1],
            'successor_published': False, 'controller_stopped': state[-1][-1] == 1}


def controller(cpu, s, case):
    def pc(key):
        return f' PC={s[key]:016x} '
    early, body = cpu.split(pc(commit.BEGIN))
    ops = trace.check_commands(case, early, body)
    writes, flushes = barrier.controller_io(cpu, s, ops)
    healthy = case == 'clean'
    require(early.count(trace.ON) == 1 and trace.OFF not in early and body.count(trace.ON) == 1 and
            body.count(trace.OFF) == 2 and body.index(pc('_sp11_nvme_init')) < body.index(trace.OFF) <
            body.index(trace.ON) < body.index('pci_nvme_admin_cmd') and
            body.split(pc(ticket.IN))[0].count('pci_nvme_read ') == 292, 'controller takeover or initial identity')
    cfg = 'pci_cfg_write nvme 00:03.0 @0x4 <- '
    ram = 'pci_cfg_write pci-testdev 00:05.0 @0x4 <- '
    require([x for x in body.splitlines() if x.startswith((cfg, ram))] == [cfg+'0x407', ram+'0x2', cfg+'0x403'] and
            body.index(ram+'0x2') < body.index(pc(ticket.IN)), 'unexpected MSE or bus master change')
    pre, call = body.split(pc('_unmount'))
    sync = call.split(pc('_VFS_SYNC'))[1].split(pc('sync.ret'))[0]
    remove = call.split(pc('_VFS_UNMOUNT'))[1].split(pc('unmount.ret'))[0]
    stop, late = call.split(pc(commit.STOP))[1].split(pc('stop.ret'))
    counts = [(x.count('pci_nvme_write '), x.count('pci_nvme_read '), x.count('pci_nvme_flush_ns '))
              for x in (pre, sync, remove, stop)]
    require(counts == [(6, 297, 2), (13+healthy, 0, 0), (14*healthy, 0, 0), (0, 259*healthy, int(healthy))] and
            'pci_nvme_' not in late and 'pci_nvme_write cid 322 ' in sync and
            sync.count('pci_nvme_err_req_status cid 322 ') == int(not healthy), 'wrong timing of controller traffic')
    final = stop.split(pc(commit.EVENT))
    require(len(final) == 3 and final[1].index(trace.OFF) < final[1].index(cfg+'0x403') and
            'pci_nvme_' not in final[2], 'STOP was not observed between store results')
    # Match each submission and completion to the same traced call. Otherwise a
    # valid bus projection could be interleaved with the wrong driver returns.
    groups = body.split(pc('_sp11_nvme_write'))[1:]
    for group, cid in zip(groups, (i for i, op in enumerate(ops, 5) if op[0] == 1), strict=True):
        issued = group.split(pc('write.ret'), 1)[0]
        require(issued.count('pci_nvme_write ') == 1 and f'pci_nvme_write cid {cid} ' in issued and
                f'pci_nvme_enqueue_req_completion cid {cid} ' in issued, 'write outside the driver call')
    if not healthy:
        issued = groups[-1].split(pc('write.ret'), 1)[0]
        require('pci_nvme_err_req_status cid 322 ' in issued and
                not trace.traffic(call.split('pci_nvme_err_req_status cid 322 ')[-1]),
                'completion outside the driver call or I/O after failure')
    return {'commands': len(ops), 'submitted_writes': len(writes), 'completed_writes_ok': len(writes)-int(not healthy),
            'reads': sum(op == 2 for op, _, _ in ops), 'flushes': flushes, 'firmware_reads': 136,
            'cid322_status': 0 if healthy else 0x280, 'final_readback': counts[-1][1], 'bus_master_disabled': True}


def users(cpu, s, pcs, token, ticks, trace_rows):
    rows = guest.trace.user_rows(cpu, pcs)
    store.receipts(rows, 'create', token, (WORK/'md0/root/boot.id').read_bytes(), ticks)
    def edge(tag):
        return f' PC={pcs["init_receipt"]:016x} X00={tag:016x} '
    _, window = cpu.split(edge(96))
    window, tail = window.split(edge(97))
    _, late = tail.split(edge(98))
    prefix = window.split(f' PC={s["_fsync"]:016x} ')[1].split(f' PC={s["_sys_close"]:016x} ')[0]
    require([v[2:] for v in data.records(prefix, s, data.REQUEST)][-1:] == [(1408, 8)] and
            [v[1] for v in data.records(window, s, '_VNOP_FSYNC')] == [1, 2] and
            'pci_nvme_' not in late and edge(64) in late and
            all(len(data.records(late, s, k)) == 1 for k in ('_fork', '_wait4', '_execve', '_exit')),
            'missing user-page fsync or no post-stop liveness')
    commit.marker_transfer(prefix, {176}, True)
    events = [r for r in trace_rows if r.key == 'init_receipt' and r.rc in (96, 97)]
    require(len(events) == 2, 'wrong save boundaries')
    create = trace_rows[trace_rows.index(events[0])+1:trace_rows.index(events[1])]
    watched = ('_open', '_write', '_fsync', '_sys_close', '_rename', '_unlink')
    require([r.key for r in create if r.key in watched] == ['_open']*3+['_write', '_fsync', '_sys_close', '_rename',
            '_open', '_write'] and [r.rc for r in create if r.key == 'syscall.ret'] == [2, 2, 0, 0, 0, 0, 0, 2, 0],
            'unexpected file result or rename')
    return {'ticks': ticks, 'el0': len(rows), 'job_exit_after_stop': 23, 'md0_restored': True,
            'entry_sp_mod16': [r.sp % 16 for r in trace_rows if r.key in ('init_start', 'job_start')]}


def inspect(d, case, token, rec):
    log, ticks = serial((d/'serial.log').read_bytes(), case, token)
    cpu = block.unique_entries((d/'cpu.log').read_text())
    report, s, pcs = rec['inputs']
    before, after = commit.fresh(), store.read_snapshot(d/'snapshot.zlib')
    observed = guest.trace.verify_startup(log, cpu, report, s, guest.INIT, True)
    entropy = rng.check_boot(log, cpu, report, s, ticket=True)
    rows = trace.rows(cpu, s, pcs)
    interface = trace.vfs(rows, case, s)
    io = controller(cpu, s, case)
    require(trace.io_returns(rows, case, s) == io['submitted_writes'], 'controller and driver write disagreement')
    return (interface | io | users(cpu, s, pcs, token, ticks, rows) | trace.medium(case, token, before, after) |
            qualification(cpu, observed, rec, case, before, after) | {'rng': entropy, 'cpu_rows': len(rows)})


def compare(boots):
    require(set(boots) == set(CASES) and len({row['qemu_pid'] for row in boots.values()}) == 2 and
            len({row['input'] for row in boots.values()}) == 1 and len({row['output'] for row in boots.values()}) == 2,
            'not two independent fresh guests or identical outputs')
    for case, row in boots.items():
        healthy = case == 'clean'
        require(type(row['qemu_pid']) is int and row['qemu_pid'] > 0 and
                row['input'] == '6ace667147e1669a6040b1ca01e48a312fcfcb5b57785d59fad652f8ff949c28' and
                row['output'] != row['input'] and (row['marker_page'], row['file_page'], row['map_xid']) == (165, 176, 5)
                and row['firmware_reads'] == 136 and row['detach_rows'] == len(trace.path(case)) and
                row['execution'] == {'sent': 5, 'host_signal': 'SIGTERM', 'qemu_exit': 0} and
                row['logs']['checkpoint.conf'] == apfs.hash_bytes(capture.RULE[case].encode()) and
                row['controller_stopped'] is row['bus_master_disabled'] is row['md0_restored'] is True and
                row['successor_published'] is False and row['job_exit_after_stop'] == 23 and row['ticks'] >= 5 and
                row['ticket_events'] == TICKETS[case] and row['store_events'] == STATES[case], 'wrong end state')
        require((row['syscall'], row['unmount_flags'], row['wait_mode'], row['withref']) == (159, 0, 1, 1) and
                row['vfs_returns'] == dict.fromkeys(('_mac_mount_check_umount', '_VFS_SYNC', '_vflush', '_VFS_UNMOUNT',
                    '_safedounmount', '_unmount'), 0) and row['direct_returns'] == ([0]*14 if healthy else
                    [0]*6+[trace.IO_ERROR]*8) and row['ramblock_errors'] == 8*(not healthy), 'wrong error path')
        require((row['commands'], row['reads'], row['submitted_writes'], row['completed_writes_ok'], row['flushes'],
                 row['cid322_status'], row['final_readback'], row['overlay_pages'], row['nxsb_page2_xid']) ==
                ((593, 556, 34, 34, 3, 0, 259, 31, 5) if healthy else (318, 297, 19, 18, 2, 0x280, 0, 17, 1)) and
                row['block0'] == (barrier.PAIR | {'xid': 6} if healthy else barrier.BASE), 'wrong bus or object graph')


def verify(ledger, *, replay):
    capture.reserve()
    ticket.private(WORK, ledger)
    require(ledger.name.startswith(capture.PREFIX) and type(replay) is bool and
            {p.name for p in ledger.iterdir()} == set(CASES) | ({'verified.json'} if replay else set()), 'not a pair')
    boots = {}
    common = None
    for case in CASES:
        d = ledger/case
        hashes = files(d, capture.FILES)
        saved = json.loads((d/'run.json').read_bytes())
        result = saved.pop('execution')
        pid = result.pop('qemu_pid')
        token = saved['serial_tx'][1].removeprefix('put ')
        with tempfile.TemporaryDirectory(dir=WORK) as staging:
            rec = capture.recipe(Path(staging), case, token)
        require(type(pid) is int and pid > 0 and rec == saved and (common is None or saved == common) and
                (d/'checkpoint.conf').read_bytes() == capture.RULE[case].encode(), 'guest, token or rule drift')
        common = saved
        boots[case] = inspect(d, case, token, rec) | {'logs': hashes, 'qemu_pid': pid, 'execution': result}
        require(files(d, capture.FILES) == hashes, 'mutated ledger')
    compare(boots)
    content = json.dumps({'boots': boots, 'efi': common['efi']}, sort_keys=True, indent=2)+'\n'
    p = ledger/'verified.json'
    if replay:
        require(p.resolve() == p and p.stat().st_nlink == 1 and p.read_text() == content, 'detach evidence drift')
    else:
        with p.open('x') as fp:
            fp.write(content)
    print('verified:', sha(p), flush=True)
    return json.loads(content)


def run(replay):
    ledger = replay.resolve(strict=True) if replay else capture.collect()
    verify(ledger, replay=bool(replay))
