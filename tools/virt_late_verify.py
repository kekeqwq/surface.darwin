"""Audit the last-read pair from the fixed build. Never execute a recorded command line."""
import json
import os
import re
import struct
import tempfile
from pathlib import Path

import apfs
import virt_late_io as io
import virt_late_trace as audit
from r0 import require, sha
from virt_detach_io import commit, guest, rng, store
from virt_feedback import STAGED, STATUS
from virt_late_io import CASES, CONFIG, FILES, WORK
from virt_late_trace import feedback, trace

ERROR = 'qemu-system-aarch64: aio failed: Input/output error\n'


def serial(raw, case, token):
    require(case in CASES, 'unknown readback guest')
    if case == 'control':
        return feedback.serial(raw, 'clean', token)
    log = raw.decode('ascii', 'replace').replace('\r', '')
    stop = re.search(r'qemu-system-aarch64: terminating on signal 15 from pid [1-9][0-9]* \(<unknown process>\)\n\Z', log)
    require(stop and log.count('terminating on signal') == log.count('TCG-TICKET:') == 1 and
            log.count('UEFI firmware (version ') == 1 and 'TCG-TICKET: generation 0\nTCG-RNG:' in log and
            not any(x in log for x in ('power: normal', 'panic(cpu', 'saved: 4096', 'restored: 4096', 'I/O error.',
                                       STATUS['clean'])), 'unexpected launch, early error or incorrect confirmation')
    log = log[:stop.start()]
    chunks = log.split(guest.trace.PROMPT)
    require(len(chunks) == 7 and not chunks[-1] and chunks[0].endswith(guest.trace.READY+'\n') and
            'Darwin 25.5.0  arm64   PID 1 running' in chunks[0] and
            'CPUs: 1   page bytes: 4096   memory MiB: 512' in chunks[0], 'incomplete session')
    tx = store.requests('create', token)
    df = 'df\n/  hfs  root_device  ro\n/System/Volumes/Data  '
    ticks = re.fullmatch(r'ticks\ncompleted sleeps: (\d+)\n', chunks[5])
    require([r.partition('\n')[0] for r in chunks[1:-1]] == tx and chunks[1] == df+'apfs  /dev/disk1s1  rw\n' and
            chunks[3] == df+'hfs  root_device  ro\n' and chunks[4] == 'job\nchild exited 23; boot ID verified\n' and
            ticks and int(ticks[1]) >= 5 and log.count(token) == log.count(STAGED) == log.count('aio failed:') == 1 and
            chunks[2].startswith(tx[1]+'\n'+STAGED+'\n') and
            chunks[2].endswith(ERROR+'scratch unmounted; md0 visible\n'+STATUS['eio']+'\n') and
            [x for x in log.splitlines() if x.startswith('store: ')] == [STATUS['eio']] and
            log.count('numMountedAPFSVolumes 0') == 1 and
            chunks[2].index('disk1s1 unmounting volume TCGData, requested by: launchd.denali (pid 1)') <
            chunks[2].index('numMountedAPFSVolumes 0') < chunks[2].index(ERROR), 'wrong late read response')
    return log, int(ticks[1])


def inspect(d, case, token, rec):
    log, ticks = serial((d/'serial.log').read_bytes(), case, token)
    cpu = io.detach.block.unique_entries((d/'cpu.log').read_text())
    report, s, pcs = rec['inputs']
    guest.trace.verify_startup(log, cpu, report, s, guest.INIT, True)
    entropy = rng.check_boot(log, cpu, report, s, ticket=True)
    rows = trace.rows(cpu, s, pcs)
    bus = audit.controller(cpu, rows, s, case)
    interface = audit.vfs(rows, case, s)
    before, after = commit.fresh(), store.read_snapshot(d/'snapshot.zlib')
    state = audit.lifecycle(cpu, rows, s, case, before, after)
    # Both arms must have the complete successful write projection. Only the
    # terminal verification read differs, after all data and bitmap I/O.
    graph = trace.medium('clean', token, before, after)
    outcome = 'clean' if case == 'control' else 'eio'
    user = feedback.users(cpu, rows, s, pcs, token, ticks, outcome)
    return (bus | interface | state | graph | user |
            {'rng': entropy, 'cpu_rows': len(rows), 'status_message': STATUS[outcome]})


def differences(left, right):
    """Compare raw bytes, not just names. Do not treat unreferenced leaf bytes as live records."""
    page = commit.PAGE
    require(len(left) == len(right) == 64 << 20, 'wrong disk length')
    require(audit.SECTOR*512 == commit.END-8192 and not any(left[commit.END-8192:commit.END]) and
            not any(right[commit.END-8192:commit.END]), 'last read was not the unused tail of the overlay')
    changed = [(i-commit.START)//page-2 for i in range(0, len(left), page) if left[i:i+page] != right[i:i+page]]
    require(set(changed) <= {178, 181, 184}, 'difference outside the catalog or volume metadata')
    delta = {}
    for p, head in ((178, (1028, 5, 2, 14)), (181, (1026, 5, 13, 0)), (184, (1026, 6, 13, 0))):
        start = commit.START+(p+2)*page
        a, b = left[start:start+page], right[start:start+page]
        require(trace.catalog.ck.header(a) == trace.catalog.ck.header(b) == head, 'wrong changed object')
        fields, spare = set(), set()
        if p == 178:
            tree = trace.catalog.tree
            allocated = set(range(248)) | set(range(4056, 4096))
            require(a[8:248] == b[8:248] and struct.unpack_from('<H', a, 42) == (192,), 'catalog header or TOC')
            for i, ((key, v), (other, w)) in enumerate(zip(tree.entries(a, True, False, 0, plain=True)[1],
                                                           tree.entries(b, True, False, 0, plain=True)[1], strict=True)):
                off, nk, back, nv = struct.unpack_from('<4H', a, 56+8*i)
                at = 4056-back
                allocated.update(range(248+off, 248+off+nk))
                allocated.update(range(at, at+nv))
                require(key == other and len(v) == len(w) == nv, 'different live catalog entry')
                oid, kind = trace.catalog.cat.split(key)
                if kind == 3 and oid in (16, 17, 18):
                    fields.update(range(at+16, at+48))  # four time fields of j_inode_val_t
                elif kind == 9 and oid == 16 and tree.u64(v, 0) == 18:
                    fields.update(range(at+8, at+16))   # date_added on the saved link
            spare = set(range(2991, 3291))-allocated
        else:
            for offset in ((256,) if p == 181 else (64, 256, 352)):
                fields.update(range(offset, offset+8))
        diff = {i for i in range(page) if a[i] != b[i]}
        require(diff <= set(range(8)) | fields | spare, 'unexplained metadata change')
        delta[str(p)] = {'different_bytes': len(diff), 'checksum_bytes': len(diff & set(range(8))),
                         'time_field_bytes': len(diff & fields), 'outside_live_records': len(diff & spare)}
    return {'changed_logical_pages': changed, 'metadata': delta, 'user_page_identical': True}


def compare(boots):
    require(set(boots) == set(CASES) and len({r['qemu_pid'] for r in boots.values()}) == 2, 'not independent guests')
    require(sha(io.REF) == io.PIN, 'feedback reference changed')
    prior = json.loads(io.REF.read_bytes())['writer']['results']['boots']
    baseline = io.base.reference()['boots']['clean']
    common = ('input', 'block0', 'commands', 'reads', 'firmware_reads', 'submitted_writes', 'completed_writes_ok',
              'flushes', 'direct_returns', 'controller_stopped', 'bus_master_disabled', 'ramblock_errors',
              'overlay_pages', 'file_page', 'marker_page', 'map_xid', 'nxsb_page2_xid', 'md0_restored', 'unmount_flags',
              'wait_mode', 'withref', 'syscall', 'vfs_returns', 'job_exit_after_stop', 'rng')
    for case in CASES:
        row = boots[case]
        good = case == 'control'
        outcome = 'clean' if good else 'eio'
        require(all(row[k] == baseline[k] == prior['clean'][k] for k in common) and
                row['output'] not in (row['input'], baseline['output'], prior['clean']['output'], prior['eio']['output']) and
                type(row['qemu_pid']) is int and row['qemu_pid'] > 0 and row['ticks'] >= 5 and row['el0'] >= 20+row['ticks']
                and row['execution'] == {'sent': 5, 'host_signal': 'SIGTERM', 'qemu_exit': 0} and
                row['logs']['checkpoint.conf'] == apfs.hash_bytes(CONFIG[case].encode()), 'guest or media drift')
        require((row['driver_returns'], row['inline_header_cid'], row['cid296_status'], row['cid338_status'],
                 row['cid597_status'], row['cid597_signed_w0'], row['reads_ok'], row['final_reads'],
                 row['final_reads_ok'], row['vfs_projection']) ==
                (592, 7, 0, 0, 0 if good else 0x281, 0 if good else -7, 555+good, 259, 258+good, 485+2*good),
                'bad final read or driver outcome')
        require(row['ticket_events'] == io.detach.TICKETS[outcome] and row['out_digest'] is good and
                row['successor_published'] is False and row['store_events'] ==
                [[1, 1, 0, 292], [2, 3, int(not good), 49], [3, 34, 3, 1]] and
                row['transitions'] == [list(v) for v in feedback.TRANSITIONS[outcome]] and
                row['reported_checked'] is good and row['status_message'] == STATUS[outcome] and
                row['query_results'] == [1]+[2 if good else 3]*2 and row['sysctl'] == 274 and
                row['query_returns'] == [0]*3 and row['copyout_sizes'] == [4]*3 and
                row['confirmation_after_stop'] is row['rechecked_after_job'] is True, 'incorrect readback publication')


def verify(ledger, *, replay):
    io.old.reserve()
    io.private(ledger)
    require(type(replay) is bool and {p.name for p in ledger.iterdir()} ==
            set(CASES) | ({'verified.json'} if replay else set()), 'unexpected pair contents')
    boots = {}
    common = None
    for case in CASES:
        d = ledger/case
        hashes = io.detach.files(d, FILES)
        saved = json.loads((d/'run.json').read_bytes())
        execution = saved.pop('execution')
        pid = execution.pop('qemu_pid')
        token = saved['serial_tx'][1].removeprefix('put ')
        with tempfile.TemporaryDirectory(dir=WORK) as tmp:
            rec = io.recipe(Path(tmp), case, token)
        require(rec == saved and (common is None or rec == common) and
                (d/'checkpoint.conf').read_bytes() == CONFIG[case].encode(), 'different inputs or fault configuration')
        common = rec
        boots[case] = inspect(d, case, token, rec) | {'logs': hashes, 'execution': execution, 'qemu_pid': pid}
        require(io.detach.files(d, FILES) == hashes, 'capture changed')
    compare(boots)
    snapshots = [store.read_snapshot(ledger/case/'snapshot.zlib') for case in CASES]
    require(all(apfs.hash_bytes(snap) == boots[case]['output'] for snap, case in zip(snapshots, CASES, strict=True)),
            'changed medium during comparison')
    content = json.dumps({'boots': boots, 'efi': common['efi'], 'reference': io.PIN,
                          'comparison': differences(*snapshots)}, sort_keys=True, indent=2)+'\n'
    p = ledger/'verified.json'
    if replay:
        require(p.resolve() == p and p.is_file() and p.stat().st_nlink == 1 and p.stat().st_uid == os.getuid() and
                p.stat().st_mode & 0o777 == 0o600 and p.read_bytes() == content.encode(), 'writer result changed')
    else:
        with p.open('x') as fp:
            fp.write(content)
    print('verified:', sha(p), flush=True)
    return json.loads(content)


def run(replay):
    return verify(replay.absolute() if replay else io.collect(), replay=bool(replay))
