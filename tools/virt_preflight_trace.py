"""Validate early refusal separately from shutdown and from the original feedback path."""
import re

import virt_detach_trace as trace
import virt_flush_trace as flush
import virt_reset_power as gate
from r0 import require
from virt_feedback_io import COPY, HANDLER, MAC, NOTIFY, QUERY, commit, store, ticket
from virt_preflight import fb, guest

RELEASE = '_denali_revoke_event'
# Indirect targets for this fixed supervisor/helper pair. dup2 has no entry PC in this filter.
DISPATCH = {1: '_exit', 2: '_fork', 3: '_read', 4: '_write', 5: '_open', 6: '_sys_close', 7: '_wait4',
            20: '_getpid', 39: '_getppid', 42: '_pipe', 55: '_reboot', 59: '_execve', 90: 'syscall.ret',
            93: '_select', 95: '_fsync', 128: '_rename', 159: '_unmount', 202: '_sysctl', 274: QUERY, 345: '_statfs64'}
CASES = ('flush', 'clean')
REFUSED = 'restart refused: storage preflight failed; console remains active'
AFTER = ['df', 'restart', 'df']
DF = 'df\n/  hfs  root_device  ro\n/System/Volumes/Data  '
ROOT_DF = DF+'hfs  root_device  ro\n'


def requests(case, token):
    require(case in CASES, 'unknown preflight case')
    return store.requests('create', token)+['restart']+(AFTER if case == 'flush' else [])


def serial(raw, case, token):
    tx = requests(case, token)
    log = raw.decode('ascii', 'replace').replace('\r', '')
    prompt = guest.trace.PROMPT
    good = case == 'clean'
    status = fb.STATUS['clean' if good else 'eio']
    require(log.count('UEFI firmware (version ') == log.count('TCG-TICKET:') == 1 and
            log.count('TCG-TICKET: generation 0\nTCG-RNG:') == log.count('TCG: PSCI power via HVC ready\n') == 1 and
            log.count('qemu-system-aarch64:') == int(not good) and log.count(token) == log.count(fb.STAGED) == 1 and
            [s for s in log.splitlines() if s.startswith('store: ')] == [status] and
            not any(t in log for t in ('saved: 4096', 'aio failed:', 'I/O error', 'panic(cpu', 'unknown command;')),
            'wrong supervisor, fault or status')
    if good:
        head = gate.power.check_serial(log, 'create', rolling=True)
        require(REFUSED not in log, 'refusal in clean guest')
    else:
        term = re.search(r'qemu-system-aarch64: terminating on signal 15 from pid [1-9][0-9]* \(<unknown process>\)\n\Z', log)
        require(term and log.count(REFUSED) == 2 and not any(t in log for t in
                ('power: normal', 'syncing disks', 'MACH Reboot', 'vfs_unmountall(', 'CPU halted')), 'not live refusal')
        head = log[:term.start()]
    parts = head.split(prompt)
    want = tx[:-1] if good else tx
    banner = (guest.trace.BANNER+'Darwin 25.5.0  arm64   PID 1 running\nservice: fork + exec + pipe + wait4 OK\n'
              'CPUs: 1   page bytes: 4096   memory MiB: 512\n'+guest.trace.READY+'\n')
    require(len(parts) == len(want)+2 and parts[0].endswith(banner) and log.count(guest.trace.BANNER) == 1 and
            log.count('numMountedAPFSVolumes 0') == 1 and not parts[-1] and
            [v.partition('\n')[0] for v in parts[1:-1]] == want and parts[1] == DF+'apfs  /dev/disk1s1  rw\n' and
            parts[2].startswith(tx[1]+'\n'+fb.STAGED+'\n') and parts[2].endswith(
                'numMountedAPFSVolumes 0)\nscratch unmounted; md0 visible\n'+status+'\n') and
            parts[2].count('disk1s1 unmounting volume TCGData, requested by: launchd.denali (pid 1)') == 1 and
            parts[3] == ROOT_DF and parts[4] == 'job\nchild exited 23; boot ID verified\n' and
            parts[6:-1] == ['restart\n'+REFUSED+'\n', ROOT_DF]*(0 if good else 2), 'incomplete preflight dialogue')
    ticks = re.fullmatch(r'ticks\ncompleted sleeps: (\d+)\n', parts[5])
    require(ticks and int(ticks[1]) >= 5, 'missing supervisor liveness')
    return head, int(ticks[1])


def revoke(cpu, rows, s, case):
    """Check the complete PCI Command-write timeline and both sides of the release store.

    This takes the entire CPU stream up to (but not including) a permitted reboot request.
    A clean guest still needs its enabled test RAM for the original FINISH callback.
    """
    require(case in CASES, 'unknown revoke case')
    from virt_preflight_layout import BASE, RELEASE_LR
    fail = case == 'flush'
    ram, nvme = flush.RAM, flush.NVME

    def pc(k):
        return f' PC={s[k]:016x} '

    firmware, body = cpu.split(pc(commit.BEGIN))
    require([v for v in firmware.splitlines() if v.startswith(ram)][-2:] == [ram+'0x2', ram+'0x0'] and
            [v for v in body.splitlines() if 'pci_cfg_write' in v] ==
            [nvme+'0x407', ram+'0x2', nvme+'0x403']+[ram+'0x0']*fail and
            body.index(ram+'0x2') < body.index(pc(ticket.IN)) < body.index(pc(commit.FENCE)), 'wrong PCI command timeline')
    _, stop = body.split(pc(commit.STOP))
    stop, done = stop.split(pc('stop.ret'))
    _, disable, end = stop.split(pc(commit.EVENT))
    require(disable.index(trace.OFF) < disable.index(nvme+'0x403') and not trace.traffic(disable) and
            'pci_nvme_' not in end+done and cpu.count(pc(RELEASE)) == disable.count(pc(RELEASE)) == 2*fail and
            not any(k in done for k in (ram, nvme)), 'release outside STOP, late I/O or controller still active')
    events = [i for i, row in enumerate(rows) if row.key == RELEASE]
    require(len(events) == 2*fail, 'missing or spurious release event')
    if fail:
        first, last = events
        before, between, after = disable.split(pc(RELEASE))
        require(nvme+'0x403' in before and between.count(ram+'0x0') == 1 and ram not in after and
                first >= 3 and last == first+1 and last+4 < len(rows) and
                [r.key for r in rows[first-3:last+5]] == [commit.EVENT, '_cycle_observe', NOTIFY, RELEASE, RELEASE,
                                                         commit.EVENT, '_cycle_observe', NOTIFY, 'stop.ret'] and
                [rows[i].regs[:4] for i in events] == [(1, 4, 2, 1), (2, 5, 0, 1)] and
                rows[first].frame == rows[last].frame and [rows[i].regs[30] for i in events] ==
                [BASE+off for off in RELEASE_LR] and
                all(rows[i].psr & 0x3df == 0x204 for i in events), 'unconfirmed, out-of-order or unrelated release')
    return {'mse_disabled_before_stop_receipt': fail, 'release_events': [list(rows[i].regs[:4]) for i in events]}


def dispatches(rows, s, case):
    """Check all dispatch boundaries. X25 is a cross-check for this build, not a syscall ABI."""
    require(case in CASES, 'unknown supervisor')
    proc, = [r.regs[0] for r in rows if r.key == '_unmount']
    numbers = []
    child = None
    for i, r in enumerate(rows):
        if r.key != '_unix_syscall':
            if r.key in ('_reboot', QUERY, '_statfs64', '_unmount'):
                require(i > 0 and rows[i-1].key == '_unix_syscall' and r.regs[0] == proc != 0,
                        'not a PID 1 dispatch')
            continue
        require(i+1 < len(rows), 'incomplete syscall dispatch')
        target = rows[i+1]
        number = target.regs[26]
        require(r.regs[25] == number == target.regs[27] and DISPATCH.get(number) == target.key and r.regs[2],
                'unexpected syscall target or number')
        if number == 90:
            require(child is None and r.regs[2] != proc and target.rc == 0, 'failed or unrelated helper dup2')
            child = r.regs[2]
        else:
            require(r.regs[2] == target.regs[0] and target.regs[30] == s['syscall.ret'], 'wrong caller or dispatcher')
            if number == 59:
                require(target.regs[0] == child, 'not the child prepared by dup2')
                child = None
        numbers.append(number)
    good = case == 'clean'
    require(set(numbers) == set(DISPATCH)-({55} if not good else set()) and numbers.count(55) == int(good) and
            child is None and numbers.count(90) == 2 and numbers.count(159) == 1 and numbers.count(274) == 5-good and
            numbers.count(345) == (7 if good else 12) and (not good or numbers[-1] == 55), 'unexpected syscall set')
    return {'unix_dispatches': len(numbers), 'reboot_calls': numbers.count(55), 'receipt_queries': numbers.count(274),
            'statfs_calls': numbers.count(345)}


def console_read(rows, end, proc, s):
    """A fresh PID 1 heartbeat, read(2) and console driver completion immediately before dispatch."""
    group = rows[end-5:end]
    require(end >= 5 and [r.key for r in group] == ['init_receipt', '_unix_syscall', '_read', '_cnread', 'syscall.ret'],
            'not a new console command')
    beat, _, call, _, ret = group
    require(beat.rc == 64 and beat.regs[2] == 1 and call.regs[0] == proc != 0 and call.regs[26:28] == (3, 3) and
            trace.returns(call, ret, s['syscall.ret']) == 0, 'not a successful PID 1 console read')


def followup(rows, proc, s):
    """After refusal, require a new command and *both* successful statfs64 calls, not just two PCs."""
    stats = [i for i, r in enumerate(rows) if r.key == '_statfs64']
    require(len(stats) == 2, 'missing or repeated df')
    console_read(rows, stats[0]-1, proc, s)
    for i in stats:
        require(i > 0 and i+1 < len(rows) and rows[i-1].key == '_unix_syscall' and rows[i+1].key == 'syscall.ret' and
                rows[i].regs[0] == proc and rows[i].regs[26:28] == (345, 345) and
                trace.returns(rows[i], rows[i+1], s['syscall.ret']) == 0, 'incomplete or unrelated df statfs')


def decisions(rows, s, case):
    """Bind each new EL0 decision to an actual read-only sysctl, PID check and md0 statfs."""
    require(case in CASES, 'unknown decision case')
    good = case == 'clean'
    n = 1 if good else 2
    val = 2 if good else 3
    names = [r.key for r in rows]
    proc, = [r.regs[0] for r in rows if r.key == '_unmount']
    at = [i for i, r in enumerate(rows) if r.key == 'init_receipt' and r.rc == 106]
    sequence = ['_unix_syscall', QUERY, MAC, HANDLER, COPY, 'copy.ret', 'syscall.ret', 'init_receipt',
                '_unix_syscall', '_getpid', 'syscall.ret', '_unix_syscall', '_statfs64', 'syscall.ret', 'init_receipt']
    require(len(at) == n and all(names.count(k) == 3+n for k in (QUERY, COPY, HANDLER, 'copy.ret')) and
            [r.rc for r in rows if r.key == 'init_receipt' and r.rc in (101, 104, 105, 106, 107, 255)] ==
            [104, 104, 105, 104]+[106, 107]*n+[101]*good and names.index('stop.ret') < at[0]-7, 'bad receipt order')
    for attempt, i in enumerate(at):
        console_read(rows, i-7, proc, s)
        group = rows[i-7:i+8]
        require([r.key for r in group] == sequence, 'missing query, PID or mount check')
        _, call, mac, _, copy, ret, done, receipt, _, pid, pid_ret, _, stat, stat_ret, decision = group
        require(call.regs[0] == pid.regs[0] == stat.regs[0] == proc != 0 and mac.regs[3] == 2 and mac.regs[4] and
                mac.regs[5:8] == (4, 0, 0) and copy.regs[:4] == (val, val, 4, 0) and
                receipt.regs[:8] == (106, val, val, 4, 0, 0, 0, 0) and
                decision.regs[:8] == (107, int(good), 0, 1, attempt, 0, 0, 0), 'wrong process, value or decision')
        trace.returns(copy, ret, s['copy.ret'])
        for entry, result, number in ((call, done, 274), (pid, pid_ret, 20), (stat, stat_ret, 345)):
            require(entry.regs[26:28] == (number, number) and trace.returns(entry, result, s['syscall.ret']) == 0,
                    'unexpected syscall number or return')
    if not good:
        require(not set(names).intersection(('_reboot', '_reboot_kernel', '_host_reboot', '_cycle_action', '_cycle_invoke',
                '_vfs_unmountall', '_halt_all_cpus', ticket.OUT, ticket.FINISH, 'halt.spin')), 'shutdown after refusal')
        for a, b in zip(at, [at[1]-7, len(rows)], strict=True):
            followup(rows[a+8:b], proc, s)
    return {'preflight_status': [val]*n, 'preflight_copyout_sizes': [4]*n, 'preflight_returns': [0]*n,
            'allowed': good, 'attempts': n, 'df_after_refusals': 0 if good else 2}
