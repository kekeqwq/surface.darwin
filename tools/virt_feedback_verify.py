"""Replay both private PID 1 status arms; do not execute a saved command or an input disk."""
import json
import os
import tempfile
from pathlib import Path

import virt_detach as previous
import virt_feedback_io as io
import virt_feedback_trace as check
from r0 import require, sha
from virt_feedback import STATUS
from virt_feedback_io import CASES, FILES, PIN, RULE, WORK


def compare(boots):
    previous.compare(boots)
    baseline = io.reference()['boots']
    match = ('block0', 'commands', 'reads', 'submitted_writes', 'completed_writes_ok', 'flushes', 'final_readback',
             'cid322_status', 'direct_returns', 'store_events', 'ticket_events', 'ramblock_errors', 'overlay_pages',
             'controller_stopped', 'vfs_returns', 'unmount_flags', 'md0_restored', 'bus_master_disabled', 'rng')
    for case in CASES:
        arm = boots[case]
        good = case == 'clean'
        require(all(arm[k] == baseline[case][k] for k in match) and arm['output'] != baseline[case]['output'],
                'changed comparison outcome or reused snapshot')
        require(arm['status_message'] == STATUS[case] and arm['sysctl'] == 274 and
                arm['query_results'] == [1]+[2 if good else 3]*2 and arm['query_returns'] == [0]*3 and
                arm['copyout_sizes'] == [4]*3 and arm['reported_checked'] is good and
                arm['confirmation_after_stop'] is arm['rechecked_after_job'] is True and
                arm['transitions'] == [list(v) for v in check.TRANSITIONS[case]] and
                arm['unmount_trace_with_feedback'] == arm['detach_rows']+2 and arm['el0'] >= 20+arm['ticks'],
                'wrong or unstable status')


def verify(ledger, *, replay):
    io.old.reserve()
    io.private(ledger)
    require(type(replay) is bool and {p.name for p in ledger.iterdir()} ==
            set(CASES) | ({'verified.json'} if replay else set()), 'wrong ledger shape')
    boots = {}
    common = None
    for case in CASES:
        d = ledger/case
        hashes = previous.files(d, FILES)
        saved = json.loads((d/'run.json').read_bytes())
        execution = saved.pop('execution')
        pid = execution.pop('qemu_pid')
        token = saved['serial_tx'][1].removeprefix('put ')
        with tempfile.TemporaryDirectory(dir=WORK) as tmp:
            rec = io.recipe(Path(tmp), case, token)
        require(saved == rec and (common is None or common == rec) and
                (d/'checkpoint.conf').read_bytes() == RULE[case].encode(), 'guest, challenge or injection drift')
        common = rec
        boots[case] = check.inspect(d, case, token, rec) | {'logs': hashes, 'execution': execution, 'qemu_pid': pid}
        require(previous.files(d, FILES) == hashes, 'changed capture during replay')
    compare(boots)
    content = json.dumps({'boots': boots, 'efi': common['efi'], 'manifest': PIN,
                          'reference': io.REF_PIN}, sort_keys=True, indent=2)+'\n'
    p = ledger/'verified.json'
    if replay:
        require(p.resolve() == p and p.is_file() and p.stat().st_nlink == 1 and p.stat().st_uid == os.getuid() and
                p.stat().st_mode & 0o777 == 0o600 and p.read_bytes() == content.encode(), 'feedback evidence drift')
    else:
        with p.open('x') as fp:
            fp.write(content)
    print('verified:', sha(p), flush=True)
    return json.loads(content)


def run(replay):
    ledger = replay.absolute() if replay else io.collect()
    return verify(ledger, replay=bool(replay))
