"""Reconstruct both fixed feedback recipes and qualify the third Flush from raw logs."""
import json
import os
import re
import tempfile
from pathlib import Path

import apfs
import virt_flush_io as io
import virt_flush_trace as audit
import virt_late_verify as last
from r0 import require, sha
from virt_detach_io import store
from virt_feedback import STATUS
from virt_flush_io import CASES, CONFIG, FILES, WORK

CONTROL = {'flush': [0, 0, 0, 1], 'control': [0, 0, 0, 0]}


def private_bytes(p):
    require(p.resolve() == p and p.is_file() and p.stat().st_nlink == 1 and p.stat().st_uid == os.getuid() and
            p.stat().st_mode & 0o777 == 0o600 and p.stat().st_size < 1 << 20, 'wrong private receipt')
    return p.read_bytes()


def compare(boots):
    require(set(boots) == set(CASES) and len({r['qemu_pid'] for r in boots.values()}) == 2 and
            sha(io.REFERENCE) == io.PIN, 'not an independent comparison')
    prior = json.loads(io.REFERENCE.read_bytes())['writer']['results']['boots']
    last.compare(prior)
    baseline = prior['control']
    common = ('input', 'block0', 'firmware_reads', 'submitted_writes', 'completed_writes_ok', 'flushes',
              'direct_returns', 'controller_stopped', 'bus_master_disabled', 'ramblock_errors', 'inline_header_cid',
              'overlay_pages', 'file_page', 'marker_page', 'map_xid', 'nxsb_page2_xid', 'md0_restored', 'unmount_flags',
              'wait_mode', 'withref', 'syscall', 'vfs_returns', 'job_exit_after_stop', 'rng', 'cid296_status')
    for case in CASES:
        row = boots[case]
        good = case == 'control'
        twin = prior['control' if good else 'late']
        require(all(row[k] == baseline[k] == twin[k] for k in common) and
                row['output'] not in (row['input'], baseline['output'], prior['late']['output']) and
                type(row['qemu_pid']) is int and row['qemu_pid'] > 0 and row['ticks'] >= 5 and
                row['el0'] >= 20+row['ticks'] and len(row['entry_sp_mod16']) == 3 and set(row['entry_sp_mod16']) <= {0, 8}
                and row['execution'] == {'sent': 5, 'host_signal': 'SIGTERM', 'qemu_exit': 0} and
                set(row['logs']) == set(FILES) and row['logs']['checkpoint.conf'] == apfs.hash_bytes(CONFIG[case].encode()),
                'wrong writer, file, challenge transport or capture')
        require((row['commands'], row['driver_returns'], row['reads'], row['reads_ok'], row['flushes_ok'],
                 row['cid338_status'], row['cid338_signed_w0'], row['cid597_status'], row['cid597_signed_w0'],
                 row['final_reads'], row['final_reads_ok'], row['vfs_projection']) ==
                ((593, 592, 556, 556, 3, 0, 0, 0, 0, 259, 259, 487) if good else
                 (334, 333, 297, 297, 2, audit.FAIL, -7, None, None, 0, 0, len(audit.stop.path()))),
                'incorrect Flush or terminal readback')
        require(row['store_events'] == [[1, 1, 0, 292], [2, 3, int(not good), 49], [3, 34, 2+good, 1]] and
                row['ticket_events'] == twin['ticket_events'] and row['out_digest'] is good and
                row['successor_published'] is False and row['reported_checked'] is good and
                row['transitions'] == twin['transitions'] and row['query_results'] == twin['query_results'] and
                row['status_message'] == STATUS['clean' if good else 'eio'] and row['sysctl'] == 274 and
                row['query_returns'] == [0]*3 and row['copyout_sizes'] == [4]*3 and
                row['confirmation_after_stop'] is row['rechecked_after_job'] is True, 'ticket or feedback mismatch')


def verify(ledger, *, replay):
    io.old.reserve()
    io.private(ledger)
    require(type(replay) is bool and {p.name for p in ledger.iterdir()} ==
            set(CASES) | {'controls.json'} | ({'verified.json'} if replay else set()), 'unexpected writer ledger')
    control = ledger/'controls.json'
    checks = json.dumps(CONTROL, sort_keys=True, indent=2).encode()
    require(private_bytes(control) == checks, 'wrong host controls')
    common = None
    boots = {}
    for case in CASES:
        d = ledger/case
        hashes = io.detach.files(d, FILES)
        saved = json.loads((d/'run.json').read_bytes())
        execution = saved.pop('execution')
        pid = execution.pop('qemu_pid')
        token = saved['serial_tx'][1].removeprefix('put ')
        require(re.fullmatch('[0-9a-f]{16}', token) and (d/'checkpoint.conf').read_bytes() == CONFIG[case].encode(),
                'wrong challenge or injection')
        with tempfile.TemporaryDirectory(dir=WORK) as tmp:
            rec = io.recipe(Path(tmp), case, token)
        require(rec == saved and (common is None or rec == common), 'not the same fixed feedback guest and commands')
        common = rec
        if case == 'flush':
            boot = audit.inspect(d, token, rec)
        else:
            # The unmodified control verifies every original call including all 259 final reads.
            boot = last.inspect(d, 'control', token, rec) | {'cid338_signed_w0': 0, 'flushes_ok': 3}
        boots[case] = boot | {'logs': hashes, 'execution': execution, 'qemu_pid': pid}
    compare(boots)
    snapshots = [store.read_snapshot(ledger/k/'snapshot.zlib') for k in CASES]
    require(all(apfs.hash_bytes(snap) == boots[k]['output'] and io.detach.files(ledger/k, FILES) == boots[k]['logs']
                for k, snap in zip(CASES, snapshots, strict=True)) and private_bytes(control) == checks, 'capture drift')
    content = json.dumps({'boots': boots, 'efi': common['efi'], 'reference': io.PIN, 'controls': CONTROL,
                          'controls_sha256': apfs.hash_bytes(checks), 'comparison': last.differences(*snapshots)},
                         sort_keys=True, indent=2)+'\n'
    p = ledger/'verified.json'
    if replay:
        require(private_bytes(p) == content.encode(), 'changed writer result')
    else:
        with p.open('x') as fp:
            fp.write(content)
    print('verified:', sha(p), flush=True)
    return json.loads(content)


def run(replay):
    return verify(replay.absolute() if replay else io.collect(), replay=bool(replay))
