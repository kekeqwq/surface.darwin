"""Rebuild, audit and compare the independent ticket/Flush restart pair without executing saved argv."""
import json
import re
import tempfile
from pathlib import Path

import apfs
import virt_flush_restart_io as io
import virt_flush_restart_trace as audit
import virt_reset_layout as layout
from r0 import require, sha
from virt_flush_restart_io import CASES, CONFIG, FILES, WORK, reset
from virt_flush_verify import CONTROL, last, private_bytes


def compare(boots):
    docs = io.references()
    previous = docs['restart-gate']['results']['boots']
    prior_flush = docs['last-flush']['writer']['results']['boots']
    known = [*previous.values(), *prior_flush.values()]
    require(set(boots) == set(CASES) and len({r['qemu_pid'] for r in boots.values()}) == 2 and
            len({r['output'] for r in boots.values()}) == 2, 'expected two independent guests')
    shared = ('input', 'block0', 'overlay_pages', 'marker_page', 'file_page', 'map_xid', 'nxsb_page2_xid',
              'firmware_reads', 'submitted_writes', 'completed_writes_ok', 'direct_returns', 'flushes',
              'unmount_flags', 'syscall', 'wait_mode', 'withref', 'vfs_returns', 'ramblock_errors',
              'md0_restored', 'controller_stopped', 'bus_master_disabled', 'job_exit_after_stop', 'rng')
    expected = previous['clean']
    for case in CASES:
        r = boots[case]
        good = case == 'clean'
        bus = prior_flush['control' if good else 'flush']
        require(type(r['qemu_pid']) is int and r['qemu_pid'] > 0 and r['output'] != r['input'] and
                re.fullmatch('[0-9a-f]{64}', r['output']) and set(r['logs']) == set(FILES) and
                all(r['output'] != v['output'] and r['logs']['run.json'] != v['logs']['run.json'] for v in known) and
                r['logs']['checkpoint.conf'] == apfs.hash_bytes(CONFIG[case].encode()) and
                r['execution'] == {'sent': 6, 'host_signal': None if good else 'SIGTERM', 'qemu_exit': 0} and
                r['ticks'] >= 5 and r['el0_before_request'] >= 16+r['ticks'] and len(r['entry_sp_mod16']) == 3 and
                set(r['entry_sp_mod16']) <= {0, 8}, 'old capture, wrong inputs or incomplete dialogue')
        require(all(r[k] == expected[k] == bus[k] for k in shared) and
                r['controller_stopped'] is r['bus_master_disabled'] is r['md0_restored'] is True and
                (r['commands'], r['driver_returns'], r['reads'], r['flushes_ok'], r['final_readback'],
                 r['cid338_status'], r['cid338_signed_w0'], r['cid597_status'], r['vfs_projection']) ==
                ((593, 592, 556, 3, 259, 0, 0, 0, 487) if good else (334, 333, 297, 2, 0, 0x280, -7, None, 226))
                and r['inline_header_cid'] == 7 and r['cid322_status'] == 0 and
                r['store_events'] == bus['store_events'] and r['ticket_before_request'] == bus['ticket_events'],
                'wrong storage result or pre-request ticket')
        require(r['ticket_events'] == r['ticket_before_request']+[[3, 0, 1, 1]]*good and
                r['callback_path'] == audit.gate.GATES['clean' if good else 'late'] and
                r['ram_failures_at_gate'] == r['ramblock_errors'] == 0 and r['ready_at_gate'] == int(good) and
                r['pe_return_signed_w0'] == (None if good else -1) and r['returned_to_halt_loop'] is (not good) and
                type(r['raw_spin_entries']) is int and (r['raw_spin_entries'] == 0 if good else r['raw_spin_entries'] >= 3)
                and r['syscall_reboot'] == 55 and r['how'] == 0 and r['normal_sync'] is True and
                r['global_forced_mounts'] == 2 and r['scratch_forced'] is False and r['psci_calls'] == 5+good and
                r['ticket_finish_called'] is r['successor_published'] is r['psci_reset_requested'] is
                r['ticket_mse_cleared_at_dispatch'] is good and r['second_firmware_boot'] is r['guest_reboot_completed']
                is False, 'unexpected shutdown, restart branch or publication')


def verify(ledger, *, replay):
    io.reserve()
    reset.base.loss.t.private(WORK, ledger)
    files = set(CASES) | {'controls.json'} | ({'verified.json'} if replay else set())
    require(type(replay) is bool and ledger.name.startswith(io.PREFIX) and {p.name for p in ledger.iterdir()} == files,
            'not a private flush restart pair')
    checks = json.dumps(CONTROL, sort_keys=True, indent=2).encode()
    require(private_bytes(ledger/'controls.json') == checks, 'host prefix controls differ')
    common = None
    boots = {}
    for case in CASES:
        d = ledger/case
        hashes = reset.detach.files(d, FILES)
        saved = json.loads((d/'run.json').read_bytes())
        execution = saved.pop('execution')
        pid = execution.pop('qemu_pid')
        token = saved['serial_tx'][1].removeprefix('put ')
        require(re.fullmatch('[0-9a-f]{16}', token) and (d/'checkpoint.conf').read_bytes() == CONFIG[case].encode(),
                'wrong challenge or config')
        io.reserve()
        with tempfile.TemporaryDirectory(dir=WORK) as stage:
            rec = io.recipe(Path(stage), case, token)
        require(saved == rec and (common is None or rec == common), 'different launch, guest or challenge')
        common = rec
        boots[case] = audit.inspect(d, case, token, rec) | {'execution': execution, 'qemu_pid': pid, 'logs': hashes}
        require(reset.detach.files(d, FILES) == hashes, 'guest evidence changed')
    compare(boots)
    snapshots = [reset.store.read_snapshot(ledger/k/'snapshot.zlib') for k in CASES]
    require(all(apfs.hash_bytes(snap) == boots[k]['output'] and reset.detach.files(ledger/k, FILES) == boots[k]['logs']
                for k, snap in zip(CASES, snapshots, strict=True)) and private_bytes(ledger/'controls.json') == checks,
            'changed restart capture')
    observation = {'boots': boots, 'efi': common['efi'], 'layout': layout.check(common['inputs'][1]),
                   'extra_ticket_returns': io.EXTRA, 'references': io.REFERENCES, 'controls_sha256': apfs.hash_bytes(checks),
                   'comparison': last.differences(*snapshots)}
    require(observation['layout'] == io.references()['restart-gate']['results']['layout'], 'power layout drift')
    content = json.dumps(observation, sort_keys=True, indent=2)+'\n'
    p = ledger/'verified.json'
    if replay:
        require(private_bytes(p) == content.encode(), 'restart replay drift')
    else:
        with p.open('x') as fp:
            fp.write(content)
    print('verified:', sha(p), flush=True)
    return json.loads(content)


def run(replay):
    return verify(replay.absolute() if replay else io.collect(), replay=bool(replay))
