"""Reconstruct a fixed TCG preflight experiment. No replay of saved shell or VM arguments."""
import json
import os
import re
import tempfile
from pathlib import Path

import apfs
import block
import virt_detach_trace as trace
import virt_feedback_trace as feedback
import virt_flush_detach as failed
import virt_flush_restart_trace as restart
import virt_late_trace as late
import virt_preflight_io as io
import virt_reset_power as gate
from r0 import require, sha
from virt_detach_io import data
from virt_flush_verify import CONTROL, last, private_bytes
from virt_preflight_io import (
    CASES,
    CONFIG,
    FILES,
    WORK,
    audit,
    commit,
    guest,
    layout,
    old,
    rng,
    store,
    ticket,
)

FIRMWARE_PCI = '63799dec523ee9c496876704b702591c143b5fa0d75d84a03b7de2ac5d274259'
SYSTEMCALLS = '7eb44232e6da37c8e6f5d2317ed5cf1d55d02032410b0ddf7007e4ca7b495df4'


def controller(cpu, rows, s, case):
    def pc(k):
        return f' PC={s[k]:016x} '
    require(case in CASES and all(s[k] == layout.BASE+pc_off for k, (pc_off, _) in layout.RETURNS.items()),
            'wrong preflight controller sites')
    good = case == 'clean'
    ops, bus = late.groups('control') if good else audit.flush.groups()
    firmware, body = cpu.split(pc(commit.BEGIN))
    config = [v for v in firmware.splitlines() if 'pci_cfg_write' in v]
    require(len(config) == 272 and apfs.hash_bytes('\n'.join(config).encode()) == FIRMWARE_PCI and
            apfs.hash_bytes('\n'.join(trace.traffic(firmware)).encode()) == trace.FIRMWARE and
            trace.traffic(body) == bus and firmware.count(trace.ON) == body.count(trace.ON) == 1 and
            trace.OFF not in firmware and body.count(trace.OFF) == 2 and body.index(pc('_sp11_nvme_init')) <
            body.index(trace.OFF) < body.index(trace.ON) < body.index('pci_nvme_admin_cmd') and
            body.split(pc(ticket.IN))[0].count('pci_nvme_read ') == 292, 'wrong command, completion or takeover')
    pre, detach = body.split(pc('_unmount'))
    sync = detach.split(pc('_VFS_SYNC'))[1].split(pc('sync.ret'))[0]
    remove = detach.split(pc('_VFS_UNMOUNT'))[1].split(pc('unmount.ret'))[0]
    sweep = detach.split(pc(commit.STOP))[1].split(pc(commit.EVENT))[0]
    require([(part.count('pci_nvme_write '), part.count('pci_nvme_read '), part.count('pci_nvme_flush_ns '))
             for part in (pre, sync, remove, sweep)] == [(6, 297, 2), (14, 0, 0), (14, 0, 0), (0, 259*good, 1)] and
            'pci_nvme_write cid 322 ' in sync and sweep.index(pc(late.FLUSH)) < sweep.index(audit.flush.TERMINAL[0]) <
            sweep.index(pc('final.flush')), 'wrong write or Flush boundary')
    if good:
        require(sweep.index(pc('final.flush')) < sweep.index('pci_nvme_read ') < sweep.index(pc(ticket.OUT)),
                'readback before Flush or no candidate')
        restart.healthy_returns(cpu, rows, s, ops, bus)
    else:
        require(trace.traffic(sweep) == audit.flush.TERMINAL and pc(ticket.OUT) not in cpu and
                sweep.index(audit.flush.TERMINAL[-1]) < sweep.index(pc('final.flush')) and pc('final.read') not in cpu,
                'completion after return, traffic or candidate after failed Flush')
        audit.flush.associate(cpu, rows, s, ops, bus)
    require(feedback.io_returns(rows, 'clean', s) == 34, 'device or store write failed')
    return {'firmware_reads': 136, 'commands': len(ops), 'driver_returns': len(ops)-1, 'inline_header_cid': 7,
            'completed_writes_ok': 34, 'reads': sum(op == 2 for op, _, _ in ops), 'flushes': 3, 'flushes_ok': 2+good,
            'submitted_writes': 34, 'cid322_status': 0, 'cid597_status': 0 if good else None,
            'cid338_status': 0 if good else audit.flush.FAIL, 'cid338_signed_w0': 0 if good else -7,
            'final_readback': 259*good, 'controller_stopped': True, 'bus_master_disabled': True}


def users(cpu, rows, s, pcs, token, ticks, case):
    # Only the original three queries belong to the feedback verifier. The extra requests
    # and EL0 decisions are checked independently against their own call/return pairs.
    first = next(i for i, r in enumerate(rows) if r.key == 'init_receipt' and r.rc == 106)-7
    proof = feedback.queries(rows[:first], 'clean' if case == 'clean' else 'eio', s)
    events = guest.trace.user_rows(cpu, pcs)
    classic = [(k, regs) for k, regs in events if not (k == 'init_receipt' and regs[0] in (104, 105, 106, 107))]
    store.receipts(classic, 'create', token, (WORK/'md0/root/boot.id').read_bytes(), ticks)
    def edge(tag):
        return f' PC={pcs["init_receipt"]:016x} X00={tag:016x} '
    _, window = cpu.split(edge(96))
    window, tail = window.split(edge(97))
    _, after = tail.split(edge(98))
    prefix = window.split(f' PC={s["_fsync"]:016x} ')[1].split(f' PC={s["_sys_close"]:016x} ')[0]
    require([v[2:] for v in data.records(prefix, s, data.REQUEST)][-1:] == [(1408, 8)] and
            [v[1] for v in data.records(window, s, '_VNOP_FSYNC')] == [1, 2] and
            'pci_nvme_' not in after and edge(64) in after and
            all(len(data.records(after, s, k)) == 1 for k in ('_fork', '_wait4', '_execve', '_exit')),
            'wrong file transfer or no post-STOP job')
    commit.marker_transfer(prefix, {176}, True)
    a, b = [i for i, r in enumerate(rows) if r.key == 'init_receipt' and r.rc in (96, 97)]
    calls = ['_open']*3+['_write', '_fsync', '_sys_close', '_rename', '_open', '_write']
    require([r.key for r in rows[a+1:b] if r.key in [*calls, '_unlink']] == calls and
            [r.rc for r in rows[a+1:b] if r.key == 'syscall.ret'] == [2, 2, 0, 0, 0, 0, 0, 2, 0], 'wrong create sequence')
    beats = [reg[1] for k, reg in events if k == 'init_receipt' and reg[0] == 64]
    query, = [i for i, r in enumerate(rows) if r.key == 'init_receipt' and r.regs[:2] == (104, 2)]
    require([r.regs[1] for r in rows[:query] if r.key == 'init_receipt' and r.rc == 64][-1:] == [ticks] and
            len(beats) >= ticks+(1 if case == 'clean' else 4), 'ticks or post-command heartbeats not confirmed')
    return proof | {'ticks': ticks, 'heartbeats': len(beats), 'el0_before_shutdown': len(events),
                    'job_exit_after_stop': 23, 'md0_restored': True,
                    'entry_sp_mod16': [r.sp % 16 for r in rows if r.key in ('init_start', 'job_start')]}


def power_path(cpu, raw, rows, s, pcs, case):
    require(case in CASES, 'unknown power case')
    if case == 'flush':
        require(not any(r.key in layout.GATES or r.key in ('_sp11_power_install_platform', '_sp11_psci_invoke',
                '_IOSetRecoveryBoot', '_sp11_power_dispatch', '_proc_shutdown', '_IOSystemShutdownNotification',
                '_mac_system_check_reboot', '_PEHaltRestart', '_PEHaltRestartInternal') for r in rows),
                'unexpected power callback on refusal')
        signals = gate.signals(cpu, '', s, 'late')
        publication = gate.publication(cpu, '', s, 'late')
        return cpu, signals | publication | {'syscall_reboot': None, 'global_shutdown': False, 'global_forced_mounts': 0,
                                              'ready_at_gate': None, 'callback_path': []}
    head, tail = gate.boundaries(cpu, s, pcs)
    split, = [i for i, r in enumerate(rows) if r.key == 'init_receipt' and r.rc == 101]
    mount, = [r.regs[0] for r in rows if r.key == '_safedounmount']
    end = rows[split:]
    require(split == head.count(' PC=') and not any(r.key in layout.GATES for r in rows[:split]) and
            [line for line in tail.splitlines() if 'pci_cfg_write' in line] == [audit.flush.RAM+'0x0'] and
            [r.rc for r in end if r.key in ('flush.ret', 'unmount.ret')] == [0]*4 and
            not any(r.key in layout.RETURNS or r.key in (late.READ, late.WRITE, late.FLUSH, audit.flush.PARSE,
                audit.RELEASE, audit.QUERY, audit.HANDLER, audit.COPY, audit.NOTIFY) for r in end),
            'new access, global unmount error or decision in shutdown')
    shutdown = gate.shutdown(end, mount)
    signals = gate.signals(cpu, tail, s, 'clean')
    published = gate.publication(cpu, tail, s, 'clean')
    require(gate.spin_records(raw, s[gate.SPIN], 'clean') == 0, 'unexpected halt spin')
    callback = restart_callback(end, s)
    return head, signals | published | shutdown | callback


def restart_callback(end, s):
    names = [r.key for r in end]
    at = names.index('_PEHaltRestart')
    require(names[at:] == ['_PEHaltRestart', '_PEHaltRestartInternal', gate.ACTION]+gate.GATES['clean']+gate.FINAL and
            not set(names[:at]).intersection(set(layout.GATES) | set(gate.FINAL)) and
            end[2].key == '_reboot' and end[2].regs[30] == s['syscall.ret'] and
            all(r.psr & 0x3df == 0x204 for r in end[at:]),
            'wrong normal reset branch or PSTATE')
    pe, internal, action, kind, ram, ready, allow, dispatch, invoke, finish, event, hvc = end[at:]
    require(pe.frame == internal.frame != action.frame and pe.regs[30] == internal.regs[30] == s[gate.SPIN] and
            action.regs[30] == layout.BASE+layout.CALLBACK and internal.regs[1] == 0 and
            all(r.frame == action.frame and r.regs[30] == action.regs[30] for r in (kind, ram, ready, allow, dispatch, invoke))
            and all(r.regs[0] == 1 for r in (pe, internal, action, kind, ram, ready, allow)) and
            [r.regs[8] for r in (ram, ready, allow)] == [0, 0, 1] and
            finish.regs[30] == layout.BASE+layout.INVOKE+0x40 and event.regs[30] == layout.BASE+layout.PUBLICATION and
            hvc.regs[30] == layout.BASE+layout.INVOKE+0x50 and hvc.frame == finish.frame, 'incorrect handoff context')
    return {'global_shutdown': True, 'ready_at_gate': allow.regs[8], 'callback_path': names[at+3:at+7]}


def inspect(d, case, token, rec):
    log, ticks = audit.serial((d/'serial.log').read_bytes(), case, token)
    raw = (d/'cpu.log').read_text()
    cpu = block.unique_entries(raw)
    report, s, pcs = rec['inputs']
    rows = trace.rows(cpu, s, pcs)
    require(sha(WORK/'tree/.cache/xnu-work/bsd/dev/arm/systemcalls.c') == SYSTEMCALLS, 'different syscall source')
    decisions = audit.decisions(rows, s, case) | audit.dispatches(rows, s, case)
    head, power = power_path(cpu, raw, rows, s, pcs, case)
    initial = rows[:head.count(' PC=')]
    guest.trace.verify_startup(log, head, report, s, guest.INIT, True)
    entropy = rng.check_boot(log, head, report, s, ticket=True)
    release = audit.revoke(head, initial, s, case)
    bus = controller(head, initial, s, case)
    before, after = commit.fresh(), store.read_snapshot(d/'snapshot.zlib')
    # Only after both events, their caller PCs and the full PCI timeline have passed, compare
    # the VFS path with the already qualified controller profile. Never edit the original trace.
    projected = [r for r in initial if r.key != audit.RELEASE]
    if case == 'flush':
        state = failed.lifecycle(head, projected, s, before)
        vfs = failed.vfs(projected, s)
    else:
        state = late.lifecycle(head, projected, s, 'control', before, after)
        vfs = late.vfs(projected, 'control', s)
    require(state.pop('successor_published') is False, 'publication before restart')
    state['ticket_before_request'] = state.pop('ticket_events')
    volume = trace.medium('clean', token, before, after)
    user = users(head, initial, s, pcs, token, ticks, case)
    return decisions | power | release | bus | state | vfs | volume | user | {'rng': entropy, 'cpu_rows': len(rows)}


def compare(boots):
    """Check storage against both prior experiments; neither supplies any of the new receipts."""
    feedback_pair = io.references()['writer']['results']['boots']
    restart_pair = json.loads(io.REFERENCE.read_bytes())['results']['boots']
    known = [*feedback_pair.values(), *restart_pair.values()]
    require(set(boots) == set(CASES) and len({v['qemu_pid'] for v in boots.values()}) == 2 and
            len({v['output'] for v in boots.values()}) == 2, 'non-independent captures')
    storage = ('input', 'block0', 'firmware_reads', 'submitted_writes', 'completed_writes_ok', 'flushes', 'flushes_ok',
               'direct_returns', 'controller_stopped', 'bus_master_disabled', 'ramblock_errors', 'inline_header_cid',
               'overlay_pages', 'file_page', 'marker_page', 'map_xid', 'nxsb_page2_xid', 'md0_restored', 'unmount_flags',
               'wait_mode', 'withref', 'syscall', 'vfs_returns', 'job_exit_after_stop', 'rng', 'commands', 'driver_returns',
               'reads', 'cid338_status', 'cid338_signed_w0', 'cid597_status', 'store_events', 'vfs_projection')
    receipt = ('sysctl', 'query_results', 'query_returns', 'copyout_sizes', 'transitions', 'reported_checked',
               'confirmation_after_stop', 'rechecked_after_job', 'out_digest')
    for case in CASES:
        row = boots[case]
        good = case == 'clean'
        bus = feedback_pair['control' if good else 'flush']
        previous = restart_pair[case]
        n = 1 if good else 2
        require(type(row['qemu_pid']) is int and row['qemu_pid'] > 0 and re.fullmatch('[a-f0-9]{64}', row['output'])
                and row['output'] != row['input'] and set(row['logs']) == set(FILES) and
                all(row['output'] != prior['output'] and all(row['logs'][k] != prior['logs'][k] for k in FILES
                    if k != 'checkpoint.conf') for prior in known) and
                row['logs']['checkpoint.conf'] == apfs.hash_bytes(CONFIG[case].encode()) and
                row['execution'] == {'sent': 6 if good else 9, 'qemu_exit': 0, 'host_signal': None if good else 'SIGTERM'},
                'wrong guest or reused capture')
        require(all(row[k] == bus[k] == previous[k] for k in storage) and all(row[k] == bus[k] for k in receipt) and
                row['cid322_status'] == 0 and row['final_readback'] == bus['final_reads'] == previous['final_readback'] and
                row['ticket_before_request'] == bus['ticket_events'] == previous['ticket_before_request'] and
                row['ticket_events'] == previous['ticket_events'], 'storage, status or ticket changed')
        require(row['ticks'] >= 5 and row['heartbeats'] >= row['ticks']+(1 if good else 4) and
                row['el0_before_shutdown'] == 20+row['heartbeats']+2*n and len(row['entry_sp_mod16']) == 3 and
                set(row['entry_sp_mod16']) <= {0, 8} and row['attempts'] == n and row['receipt_queries'] == 3+n and
                row['preflight_status'] == [2 if good else 3]*n and row['preflight_returns'] == [0]*n and
                row['preflight_copyout_sizes'] == [4]*n and row['df_after_refusals'] == 2*int(not good) and
                row['statfs_calls'] == (7 if good else 12), 'wrong PID 1 attempts or liveness')
        require(row['release_events'] == ([] if good else [[1, 4, 2, 1], [2, 5, 0, 1]]) and
                row['mse_disabled_before_stop_receipt'] is (not good) and row['reboot_calls'] == int(good) and
                row['allowed'] is row['global_shutdown'] is row['ticket_finish_called'] is row['successor_published']
                is row['psci_reset_requested'] is row['ticket_mse_cleared_at_dispatch'] is good and
                row['psci_calls'] == 5+good and row['callback_path'] == (gate.GATES['clean'] if good else []) and
                row['ready_at_gate'] == (1 if good else None) and row['syscall_reboot'] == (55 if good else None) and
                row['global_forced_mounts'] == 2*good, 'unsafe shutdown or unconfirmed revocation')
        if good:
            require(row['how'] == 0 and row['normal_sync'] is True and row['scratch_forced'] is False,
                    'wrong clean shutdown')
        else:
            require(not {'how', 'normal_sync', 'scratch_forced'}.intersection(row), 'shutdown claimed on refusal')


def verify(ledger, *, replay):
    old.reserve()
    os.umask(0o077)
    io.private(ledger)
    files = {*CASES, 'controls.json'} | ({'verified.json'} if replay else set())
    require(type(replay) is bool and {p.name for p in ledger.iterdir()} == files, 'not an isolated preflight pair')
    controls = json.dumps(CONTROL, sort_keys=True, indent=2).encode()
    require(private_bytes(ledger/'controls.json') == controls, 'wrong host controls')
    common = None
    boots = {}
    for case in CASES:
        old.reserve()
        d = ledger/case
        hashes = io.original.reset.detach.files(d, FILES)
        raw = private_bytes(d/'run.json')
        saved = json.loads(raw)
        require(json.dumps(saved, indent=2).encode() == raw, 'non-canonical recording or duplicate field')
        execution = saved.pop('execution')
        pid = execution.pop('qemu_pid')
        token = saved['serial_tx'][1].removeprefix('put ')
        with tempfile.TemporaryDirectory(dir=WORK) as stage:
            rec = io.recipe(Path(stage), case, token)
        shared = io.common(rec, case, token)
        require(saved == rec and (common is None or shared == common) and type(pid) is int and pid > 0 and
                execution == {'sent': len(rec['serial_tx']), 'host_signal': None if case == 'clean' else 'SIGTERM',
                              'qemu_exit': 0} and (d/'checkpoint.conf').read_bytes() == CONFIG[case].encode(),
                'different launch, inputs or execution')
        common = shared
        boots[case] = inspect(d, case, token, rec) | {'qemu_pid': pid, 'execution': execution, 'logs': hashes}
    compare(boots)
    snapshots = [store.read_snapshot(ledger/k/'snapshot.zlib') for k in CASES]
    require(all(apfs.hash_bytes(snap) == boots[k]['output'] and io.original.reset.detach.files(ledger/k, FILES) ==
                boots[k]['logs'] for k, snap in zip(CASES, snapshots, strict=True)) and
            private_bytes(ledger/'controls.json') == controls, 'capture changed')
    report = {'boots': boots, 'efi': common['efi'], 'manifest': layout.MANIFEST, 'fields': common['fields'],
              'reference': io.PIN, 'argv_sha256': io.digest(common['argv']), 'site_map_sha256': io.SITES,
              'controls_sha256': apfs.hash_bytes(controls), 'comparison': last.differences(*snapshots)}
    text = json.dumps(report, sort_keys=True, indent=2)+'\n'
    require(token not in text and 'put ' not in text and '/Users/' not in text, 'private inputs')
    p = ledger/'verified.json'
    if replay:
        require(private_bytes(p) == text.encode(), 'preflight replay drift')
    else:
        with p.open('x') as fp:
            fp.write(text)
    print('verified:', sha(p), flush=True)
    return json.loads(text)


def run(replay):
    return verify(replay.absolute() if replay else io.collect(), replay=bool(replay))
