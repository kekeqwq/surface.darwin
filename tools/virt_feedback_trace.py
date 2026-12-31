"""Correlate the fixture's actual I/O completions, advisory state and PID 1 sysctl reads."""
import re

import virt_detach as previous
import virt_detach_trace as trace
import virt_feedback_io as io
from r0 import require
from virt_detach_io import CASES, commit, data, guest, store
from virt_feedback import STAGED, STATUS

TRANSITIONS = {
    'eio': [(1, 0, 1, 1), (2, 1, 5, 1), (3, 5, 3, 3)],
    'clean': [(1, 0, 1, 1), (2, 1, 4, 1), (3, 4, 2, 2)],
}


def serial(raw, case, token):
    log = raw.decode('ascii', 'replace').replace('\r', '')
    stop = re.search(r'qemu-system-aarch64: terminating on signal 15 from pid [1-9][0-9]* \(<unknown process>\)\n\Z', log)
    require(case in CASES and stop and log.count('terminating on signal') == 1 and log.count('TCG-TICKET:') == 1 and
            log.count('UEFI firmware (version ') == 1 and 'TCG-TICKET: generation 0\nTCG-RNG:' in log and
            not any(x in log for x in ('power: normal', 'panic(cpu', 'saved: 4096', 'restored: 4096')),
            'unexpected launch, power path or premature save')
    log = log[:stop.start()]
    parts = log.split(guest.trace.PROMPT)
    require(len(parts) == 7 and not parts[-1] and parts[0].endswith(guest.trace.READY+'\n') and
            'Darwin 25.5.0  arm64   PID 1 running' in parts[0] and
            'CPUs: 1   page bytes: 4096   memory MiB: 512' in parts[0], 'wrong guest console')
    requests = store.requests('create', token)
    df = 'df\n/  hfs  root_device  ro\n/System/Volumes/Data  '
    tail = 'scratch unmounted; md0 visible\n'+STATUS[case]+'\n'
    ticks = re.fullmatch(r'ticks\ncompleted sleeps: (\d+)\n', parts[5])
    require([r.partition('\n')[0] for r in parts[1:-1]] == requests and
            parts[1] == df+'apfs  /dev/disk1s1  rw\n' and parts[3] == df+'hfs  root_device  ro\n' and
            parts[4] == 'job\nchild exited 23; boot ID verified\n' and ticks and int(ticks[1]) >= 5 and
            parts[2].startswith(requests[1]+'\n'+STAGED+'\n') and parts[2].endswith(tail) and
            log.count(token) == log.count(STAGED) == log.count('scratch unmounted; md0 visible') == 1 and
            all(log.count(message) == int(k == case) for k, message in STATUS.items()) and
            [x for x in log.splitlines() if x.startswith('store: ')] == [STATUS[case]], 'wrong PID 1 feedback')
    first, end = parts[2].split('disk1s1 unmounting volume TCGData, requested by: launchd.denali (pid 1)')
    eio = case == 'eio'
    require(log.count('aio failed:') == int(eio) and log.count('I/O error') == 8*eio and
            first.count(io.fault.DIAGNOSTIC) == int(eio) and end.count('disk1: I/O error.\n') == 7*eio and
            log.count('numMountedAPFSVolumes 0') == end.count('numMountedAPFSVolumes 0') == 1,
            'missing detach or incorrect number or timing of errors')
    return log, int(ticks[1])


def io_returns(rows, case, s):
    """Include both header/bitmap setup continuations on this build, not just the data path."""
    store_call, driver = '_native_ufs_store_write', '_sp11_nvme_write'
    names = (store_call, driver, 'write.ret', 'run.ret', 'bits.ret', *io.SETUP)
    path = [r for r in rows if r.key in names]
    writes = [(lba, n) for op, lba, n in trace.commands(case) if op == 1]
    require(len(path) == len(writes)*4, 'wrong write count')
    for i, (lba, n) in enumerate(writes):
        a, b, c, d = path[4*i:4*i+4]
        target = tuple(io.SETUP)[i] if i < 2 else 'run.ret' if lba == commit.FIRST+8 else 'bits.ret'
        require((a.key, b.key, c.key, d.key) == (store_call, driver, 'write.ret', target) and
                a.regs[:2] == ((lba-commit.FIRST)//8, n//8) and b.regs[1:3] == (lba, n) and
                a.regs[2] == b.regs[3] != 0, 'wrong store arguments or site')
        failed = case == 'eio' and lba == 32800
        require(trace.returns(b, c, s['write.ret']) == (0xfffffff9 if failed else 0) and
                trace.returns(a, d, s[target]) == int(not failed), 'wrong store or controller result')
    return len(writes)


def observers(rows, case):
    indices = [i for i, r in enumerate(rows) if r.key == io.NOTIFY]
    require(case in CASES and len(indices) == 3, 'expected three state transitions')
    for i, event, expected in zip(indices, previous.STATES[case], TRANSITIONS[case], strict=True):
        commit_event, power, note = rows[i-2:i+1]
        require(commit_event.key == commit.EVENT and power.key == '_cycle_observe' and
                list(commit_event.regs[:4]) == list(power.regs[:4]) == event and note.regs[:4] == expected and
                note.regs[30] == power.regs[30] and note.frame == power.frame and
                note.psr & 0x3df == power.psr & 0x3df == 0x204, 'misplaced or wrong feedback transition')
    # Only the three checked tail observations are new inside the old path.
    # Keep all actual command, result, syscall and VFS rows in their original order.
    return [r for r in rows if r.key != io.NOTIFY]


def user_events(case):
    require(case in CASES, 'unknown feedback outcome')
    v = TRANSITIONS[case][-1][-1]
    return [(104, 0, 1, 4, 0), (104, 1, v, 4, 0), (105, int(v == 2), v, 0, 0), (104, 2, v, 4, 0)]


def queries(rows, case, s):
    flags = [i for i, r in enumerate(rows) if r.key == 'init_receipt' and r.rc in (104, 105)]
    expected = user_events(case)
    require([rows[i].regs[:8] for i in flags] == [words+(0, 0, 0) for words in expected] and flags[2] == flags[1]+1,
            'missing or incorrect user read, decision or recheck')
    values = [expected[i][2] for i in (0, 1, 3)]
    names = [r.key for r in rows]
    path = ['_unix_syscall', io.QUERY, io.MAC, io.HANDLER, io.COPY, 'copy.ret', 'syscall.ret', 'init_receipt']
    require(all(names.count(k) == 3 for k in (io.QUERY, io.HANDLER, io.COPY, 'copy.ret')), 'unexpected receipt queries')
    proc, = [r.regs[0] for r in rows if r.key == '_unmount']
    for i, value in zip((flags[0], flags[1], flags[3]), values, strict=True):
        group = rows[i+1-len(path):i+1]
        require([r.key for r in group] == path, 'sysctlbyname request, MAC, copyout or syscall sequence')
        _, call, mac, _, copied, ret, done, _ = group
        # Original userland_sysctl() passes the MIB depth, old pointer/size
        # and new pointer/size to MACF before invoking the registered handler.
        require(call.regs[0] == proc != 0 and mac.regs[3] == 2 and mac.regs[4] != 0 and
                mac.regs[5:8] == (4, 0, 0), 'different process, size or non-read-only request')
        require(call.regs[26:28] == (274, 274) and copied.regs[:4] == (value, value, 4, 0) and
                trace.returns(call, done, s['syscall.ret']) == 0, 'sysctlbyname status or payload')
        trace.returns(copied, ret, s['copy.ret'])  # void marker: check only LR, frame and execution mode
    exposed = [r.rc for r in rows if r.key == 'init_receipt' and r.rc in (96, 97, 98, 104, 105)]
    require(exposed == [104, 96, 97, 98, 104, 105, 104] and
            names.index(io.NOTIFY) < flags[0] < names.index('_unmount') < names.index('stop.ret') < flags[1] and
            flags[2] < max(i for i, k in enumerate(names) if k == 'job_receipt') < flags[3] and
            any(r.key == 'init_receipt' and r.rc == 49 for r in rows[flags[2]+1:flags[3]]),
            'read before STOP or recheck before the post-detach job')
    return {'sysctl': 274, 'query_results': values, 'copyout_sizes': [4]*3, 'query_returns': [0]*3,
            'reported_checked': bool(expected[2][1]), 'transitions': [list(v) for v in TRANSITIONS[case]],
            'confirmation_after_stop': True, 'rechecked_after_job': True}


def users(cpu, rows, s, pcs, token, ticks, case):
    events = guest.trace.user_rows(cpu, pcs)
    extra = queries(rows, case, s)
    classic = [(k, regs) for k, regs in events if not (k == 'init_receipt' and regs[0] in (104, 105))]
    store.receipts(classic, 'create', token, (io.WORK/'md0/root/boot.id').read_bytes(), ticks)
    def edge(tag):
        return f' PC={pcs["init_receipt"]:016x} X00={tag:016x} '
    _, window = cpu.split(edge(96))
    window, rest = window.split(edge(97))
    _, late = rest.split(edge(98))
    prefix = window.split(f' PC={s["_fsync"]:016x} ')[1].split(f' PC={s["_sys_close"]:016x} ')[0]
    require([v[2:] for v in data.records(prefix, s, data.REQUEST)][-1:] == [(1408, 8)] and
            [v[1] for v in data.records(window, s, '_VNOP_FSYNC')] == [1, 2] and
            'pci_nvme_' not in late and edge(64) in late and
            all(len(data.records(late, s, k)) == 1 for k in ('_fork', '_wait4', '_execve', '_exit')),
            'missing fsync or post-detach progress')
    commit.marker_transfer(prefix, {176}, True)
    start, end = [i for i, r in enumerate(rows) if r.key == 'init_receipt' and r.rc in (96, 97)]
    writes = rows[start+1:end]
    calls = ['_open']*3+['_write', '_fsync', '_sys_close', '_rename', '_open', '_write']
    require([r.key for r in writes if r.key in [*calls, '_unlink']] == calls and
            [r.rc for r in writes if r.key == 'syscall.ret'] == [2, 2, 0, 0, 0, 0, 0, 2, 0], 'wrong create sequence')
    return extra | {'ticks': ticks, 'el0': len(events), 'job_exit_after_stop': 23, 'md0_restored': True,
                    'entry_sp_mod16': [r.sp % 16 for r in rows if r.key in ('init_start', 'job_start')]}


def inspect(d, case, token, rec):
    log, ticks = serial((d/'serial.log').read_bytes(), case, token)
    cpu = previous.block.unique_entries((d/'cpu.log').read_text())
    report, s, pcs = rec['inputs']
    before, after = commit.fresh(), store.read_snapshot(d/'snapshot.zlib')
    executed = guest.trace.verify_startup(log, cpu, report, s, guest.INIT, True)
    entropy = io.rng.check_boot(log, cpu, report, s, ticket=True)
    rows = trace.rows(cpu, s, pcs)
    interface = trace.vfs(observers(rows, case), case, s)
    bus = previous.controller(cpu, s, case)
    require(io_returns(rows, case, s) == bus['submitted_writes'], 'controller and driver disagree')
    return (interface | bus | users(cpu, rows, s, pcs, token, ticks, case) | trace.medium(case, token, before, after) |
            previous.qualification(cpu, executed, rec, case, before, after) |
            {'rng': entropy, 'cpu_rows': len(rows), 'status_message': STATUS[case],
             'unmount_trace_with_feedback': interface['detach_rows']+2})
