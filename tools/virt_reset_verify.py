"""Rebuild and replay each fixed ticket restart input. A RESET call is not a second boot."""
import json
import os
import tempfile
from pathlib import Path

import apfs
import virt_reset_io as io
import virt_reset_layout as layout
import virt_reset_power as gate
import virt_reset_trace as audit
from r0 import require, sha
from virt_reset_io import CASES, CONFIG, FILES, WORK, detach


def inspect(d, case, token, rec):
    _, s, pcs = rec['inputs']
    raw = (d/'cpu.log').read_text()
    count = gate.spin_records(raw, s[gate.SPIN], case)
    cpu = detach.block.unique_entries(raw)
    head, tail = gate.boundaries(cpu, s, pcs)
    volume = audit.storage(d, case, token, rec, head)
    rows = audit.trace.rows(cpu, s, pcs)
    start, = [i for i, r in enumerate(rows) if r.key == 'init_receipt' and r.rc == 101]
    mount, = [r.regs[0] for r in rows if r.key == '_safedounmount']
    shutdown = gate.shutdown(rows[start:], mount)
    branch = gate.gate(rows[start:], s, case)
    signals = gate.signals(cpu, tail, s, case)
    publication = gate.publication(cpu, tail, s, case)
    require(branch['ram_failures_at_gate'] == volume['ramblock_errors'] and
            len(rows) == head.count(' PC=')+len(rows[start:]) and
            [r.rc for r in rows[start:] if r.key in ('flush.ret', 'unmount.ret')] == [0]*4 and
            all(r.key not in io.POINTS or r.key in ('final.read', 'final.flush') for r in rows[:start]),
            'bad boundary, global unmount or early power gate')
    el0 = volume.pop('el0')
    return volume | shutdown | branch | signals | publication | {
        'raw_spin_entries': count, 'cpu_rows': len(rows), 'el0_before_request': el0,
        'second_firmware_boot': False, 'guest_reboot_completed': False}


def compare(boots):
    require(sha(io.REFERENCE) == io.PIN and set(boots) == set(CASES) and
            len({b['qemu_pid'] for b in boots.values()}) == len({b['output'] for b in boots.values()}) == len(CASES),
            'expected three independent restart guests')
    later = json.loads(io.REFERENCE.read_bytes())['writer']['results']['boots']['late']
    baseline = io.last.base.reference()['boots'] | {'late': later}
    common = ('input', 'block0', 'bus_master_disabled', 'commands', 'completed_writes_ok', 'controller_stopped',
              'direct_returns', 'file_page', 'firmware_reads', 'flushes', 'job_exit_after_stop', 'map_xid', 'marker_page',
              'md0_restored', 'nxsb_page2_xid', 'overlay_pages', 'ramblock_errors', 'reads', 'rng', 'store_events',
              'submitted_writes', 'syscall', 'unmount_flags', 'vfs_returns', 'wait_mode', 'withref')
    for case in CASES:
        r = boots[case]
        prior = baseline[case]
        good = case == 'clean'
        early = case == 'eio'
        require(type(r['qemu_pid']) is int and r['qemu_pid'] > 0 and r['ticks'] >= 5 and
                r['output'] not in (r['input'], prior['output']) and all(r[k] == prior[k] for k in common) and
                r['logs']['checkpoint.conf'] == apfs.hash_bytes(CONFIG[case].encode()) and
                r['execution'] == {'sent': 6, 'host_signal': None if good else 'SIGTERM', 'qemu_exit': 0},
                'wrong inputs, closing state or process outcome')
        require(r['el0_before_request'] >= r['ticks']+16 and len(r['entry_sp_mod16']) == 3 and
                set(r['entry_sp_mod16']) <= {0, 8} and (r.get('vfs_projection') == 485 if case == 'late' else
                (r['device_ioctls'], r['detach_rows']) == (7, len(audit.trace.path(case)))), 'wrong EL0 or VFS projection')
        require((r['cid322_status'], r['cid597_status'], r['failed_driver_w0_signed'], r['final_readback']) ==
                ((0x280, None, -7, 0) if early else (0, 0, None, 259) if good else (0, 0x281, -7, 259)) and
                r['ticket_before_request'] == prior['ticket_events'] == audit.TICKETS[case] and
                r['ticket_events'] == audit.TICKETS[case]+[[3, 0, 1, 1]]*good, 'bad fault or handoff sequence')
        require(r['callback_path'] == gate.GATES[case] and r['ram_failures_at_gate'] == r['ramblock_errors'] and
                r['ready_at_gate'] == (None if early else int(good)) and r['pe_return_signed_w0'] == (None if good else -1)
                and r['returned_to_halt_loop'] is (not good) and type(r['raw_spin_entries']) is int and
                (r['raw_spin_entries'] == 0 if good else r['raw_spin_entries'] >= 3), 'wrong denial or loop')
        require(r['syscall_reboot'] == 55 and r['how'] == 0 and r['normal_sync'] is True and
                r['global_forced_mounts'] == 2 and r['scratch_forced'] is False and r['psci_calls'] == 5+good and
                r['ticket_finish_called'] is r['successor_published'] is r['psci_reset_requested'] is
                r['ticket_mse_cleared_at_dispatch'] is good and
                r['second_firmware_boot'] is r['guest_reboot_completed'] is False, 'wrong global power result')


def verify(ledger, *, replay):
    io.base.reserve()
    io.base.loss.t.private(WORK, ledger)
    require(type(replay) is bool and ledger.name.startswith(io.PREFIX) and
            {p.name for p in ledger.iterdir()} == set(CASES) | ({'verified.json'} if replay else set()),
            'unexpected restart ledger')
    common = None
    boots = {}
    for case in CASES:
        d = ledger/case
        hashes = detach.files(d, FILES)
        saved = json.loads((d/'run.json').read_bytes())
        execution = saved.pop('execution')
        pid = execution.pop('qemu_pid')
        token = saved['serial_tx'][1].removeprefix('put ')
        io.base.reserve()
        with tempfile.TemporaryDirectory(dir=WORK) as stage:
            rec = io.recipe(Path(stage), case, token)
        require(saved == rec and (common is None or common == rec) and
                (d/'checkpoint.conf').read_bytes() == CONFIG[case].encode(), 'recipe, challenge or rule changed')
        common = rec
        boots[case] = inspect(d, case, token, rec) | {'qemu_pid': pid, 'execution': execution, 'logs': hashes}
        require(detach.files(d, FILES) == hashes, 'capture changed')
    compare(boots)
    content = json.dumps({'boots': boots, 'efi': common['efi'], 'layout': layout.check(common['inputs'][1]),
                          'detach_reference': io.last.base.REF_PIN, 'last_read_reference': io.PIN},
                         sort_keys=True, indent=2)+'\n'
    p = ledger/'verified.json'
    if replay:
        require(p.resolve() == p and p.is_file() and p.stat().st_nlink == 1 and p.stat().st_uid == os.getuid() and
                p.stat().st_mode & 0o777 == 0o600 and p.read_bytes() == content.encode(), 'restart replay drift')
    else:
        with p.open('x') as fp:
            fp.write(content)
    print('verified:', sha(p), flush=True)
    return json.loads(content)


def run(replay):
    return verify(replay.absolute() if replay else io.collect(), replay=bool(replay))
