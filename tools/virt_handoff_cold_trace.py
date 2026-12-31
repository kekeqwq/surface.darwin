"""Cold handoff: distinguish a rejected blank claim from a separate read-only file lookup."""
import contextlib
import io
import struct
from collections import Counter

import apfs
import block
from r0 import require
from virt_detach_trace import returns
from virt_handoff_chain_verify import CHECKS, bus
from virt_handoff_cold_io import CASES, ROLES, ctrl, mount
from virt_preflight_trace import COPY, HANDLER, MAC, NOTIFY, QUERY, commit, ticket

READER_FIRMWARE = 'ded7a23695b48ea7d7ae159b55c071278518ab01a861e9eeae9066a998fdd5c2'
STATES = [(1, 1, 15, 292), (2, 0, 0, 0), (3, 0, 0, 1)]
NOTES = [(1, 0, 6, 0), (2, 6, 6, 0), (3, 6, 6, 0)]


def stream(raw, s, case, role):
    """The request/refuse log has one repeated pre-TB dump at the helper's dup2 dispatch."""
    require(case in CASES and role in ROLES, 'unknown capture')
    cpu = block.unique_entries(raw)
    duplicate = (case, role) == ('request', 'refuse')
    if duplicate:
        packets = raw.split(' PC=')
        a, b = packets[1170:1172]
        require(a == b and a.startswith(f'{s["_unix_syscall"]:016x} ') and 'X25=000000000000005a' in a.split() and
                'pci_' not in a and 'arm_psci_' not in a and ' PC='.join(packets[:1171]+packets[1172:]) == cpu,
                'not the sole repeated dup2 entry')
    else:
        require(cpu == raw, 'unexpected duplicate CPU record')
    head = cpu.partition(' PC=')[0]
    firmware = bus.FIRMWARE if role == 'refuse' else READER_FIRMWARE
    require([(int(a, 16), int(b, 16)) for a, b in ticket.power.PSCI.findall(head)] == CHECKS[:2] and
            cpu.count('arm_psci_call') == 2 and apfs.hash_bytes('\n'.join(bus.pci(head)).encode()) == firmware and
            not any(k in cpu for k in ('virtio_blk_handle_write', 'qemu_system_', 'pci_nvme_write', 'pci_nvme_flush',
                                       'pci_nvme_err_', '@handoff ')), 'wrong firmware, device write or PSCI request')
    return cpu, int(duplicate)


def controller(cpu, rows, s):
    """Bind every NVMe command and completion to its own filtered CPU packet, before the refusal."""
    names = [r.key for r in rows]
    forbidden = (ticket.IN, ticket.OUT, ticket.EVENT, ticket.FINISH, commit.FENCE, ctrl.audit.RELEASE,
                 ctrl.data.ATTACH, ctrl.data.DIRECT, apfs.SEED, apfs.MODE, *apfs.GUARD, '_mount', '_unmount',
                 '_vnode_setasfirmlink', '_sp11_nvme_probe_ecam', '_panic', '_panic_with_options', '_cs_invalid_page')
    require(not set(names).intersection(forbidden) and [k for k in names if k in ctrl.layout.POWER] ==
            ['_cycle_observe']*3+['_cycle_install'] and not set(names).intersection(ctrl.layout.GATES) and
            [r.regs[:4] for r in rows if r.key == apfs.EVENT] == [(1, 0, 0, 0), (2, 144, 144, 1),
                (3, ctrl.c2.MD_SIZE, commit.SIZE, 1), (4, 1, 1, 1), (10, 1, 1, 0)], 'unexpected ticket, mount or shutdown')
    ops = commit.prefix_ops()
    calls = [i for i, k in enumerate(names) if k in (*bus.DRIVERS, bus.PARSE)]
    order = ['gpt.first', 'gpt.last', 'inline']+['gpt.scan']*32+['initial.read']*257
    start = names.index(commit.BEGIN)
    end = names.index(commit.EVENT)
    require(len(ops) == len(calls) == len(order) == 292 and calls[0] == start+2 and calls[-1]+2 == end and
            names.count(commit.BEGIN) == names.count('_sp11_nvme_init') == 1 and names[start+1] == '_sp11_nvme_init' and
            all(op[0] == 2 for op in ops) and not set(names[start:]).intersection((ctrl.data.REQUEST, 'write.ret')) and
            [k for k in names if k in ctrl.layout.RETURNS] == [k for k in order if k != 'inline'],
            'not exactly the full 292-read qualification')
    groups = bus.transactions(ops)
    expected = {start: [ctrl.audit.flush.NVME+'0x407'],
                start+1: [ctrl.trace.OFF.rstrip(), ctrl.trace.ON.rstrip()]+[v for g in groups[:4] for v in g],
                end+6: [ctrl.trace.OFF.rstrip(), ctrl.audit.flush.NVME+'0x403']}
    for cid, (i, op, label) in enumerate(zip(calls, ops, order, strict=True), 5):
        require(i not in expected, 'PCI action overlaps command')
        bus.driver(rows, i, cid, op, label, rows[calls[0]].regs[0], s)
        expected[i] = groups[cid-1]
    packets = cpu.split(' PC=')[1:]
    require(len(packets) == len(rows), 'incomplete CPU/PCI pairing')
    for i, packet in enumerate(packets):
        require(bus.pci(packet) == expected.get(i, []), 'misplaced NVMe command, completion or PCI event: '+str(i+1))
    path = [commit.EVENT, '_cycle_observe', NOTIFY]
    require(names[end:end+12] == path+[commit.STOP]+path*2+['_cycle_install', '_load_init_program_at_path'] and
            names.count(commit.STOP) == 1 and names.count(commit.EVENT) == names.count(NOTIFY) == 3 and
            [r.regs[:4] for r in rows if r.key == commit.EVENT] == STATES and
            [r.regs[:4] for r in rows if r.key == NOTIFY] == NOTES and
            [r.regs[30]-ctrl.layout.BASE for r in rows[end:end+11]] == [0x5257890, 0x5257090, 0x5257090,
                0x4ee80f8, 0x5258e80, 0x5257090, 0x5257090, 0x52590fc, 0x5257090, 0x5257090, 0x4ee80fc] and
            rows[end+3].frame == rows[end+10].frame and all(r.psr & 0x3df == 0x204 for r in rows[end:end+11]),
            'missing rejection, stopped controller or receipt')
    for i in (end, end+4, end+7):
        event, observer, note = rows[i:i+3]
        require(event.regs[:4] == observer.regs[:4] and observer.frame == note.frame, 'wrong feedback producer')
    return {'status': rows[end].regs[2], 'store_events': STATES, 'feedback_events': NOTES,
            'reads': len(ops), 'firmware_reads': 136, 'driver_returns': len(ops)-1, 'inline_header_cid': 7,
            'last_read_cid': len(groups), 'window_pages': commit.BLOCKS, 'writes': 0, 'flushes': 0,
            'controller_stopped': True, 'bus_master_disabled': True, 'ticket_consumed': False,
            'ticket_published': False, 'fence_called': False, 'mounted': False}


def decision(rows, s):
    """Status 15 is not a public sysctl error. PID 1 reads UNKNOWN successfully and denies restart."""
    audit = ctrl.audit
    names = [r.key for r in rows]
    i, = [i for i, r in enumerate(rows) if r.key == 'init_receipt' and r.rc == 106]
    group = rows[i-7:i+8]
    require(all(names.count(k) == 1 for k in (QUERY, HANDLER, COPY, 'copy.ret')) and
            [r.key for r in group] == ['_unix_syscall', QUERY, MAC, HANDLER, COPY, 'copy.ret', 'syscall.ret',
                'init_receipt', '_unix_syscall', '_getpid', 'syscall.ret', '_unix_syscall', '_statfs64',
                'syscall.ret', 'init_receipt'], 'missing preflight query or result')
    _, query, mac, _, copied, ret, done, receipt, _, pid, pid_ret, _, stat, stat_ret, choice = group
    proc = query.regs[0]
    require(proc == stat.regs[0] == pid.regs[0] != 0 and mac.regs[3] == 2 and mac.regs[4] and mac.regs[5:8] == (4, 0, 0)
            and copied.regs[:4] == (6, 0, 4, 0) and receipt.regs[:8] == (106, 0, 0, 4, 0, 0, 0, 0) and
            choice.regs[:8] == (107, 0, 0, 1, 0, 0, 0, 0), 'wrong requester, copy, public status or decision')
    returns(copied, ret, s['copy.ret'])  # void marker
    for entry, result, number in ((query, done, 274), (pid, pid_ret, 20), (stat, stat_ret, 345)):
        require(entry.regs[26:28] == (number, number) and returns(entry, result, s['syscall.ret']) == 0,
                'wrong syscall number or result')
    audit.followup(rows[:i-7], proc, s)
    audit.console_read(rows, i-7, proc, s)
    audit.followup(rows[i+8:], proc, s)
    jobs = [j for j, name in enumerate(names) if name == '_pipe']
    require(len(jobs) == 2 and jobs[0] < i < jobs[1] and '_statfs64' in names[i+8:jobs[1]] and
            names.count('_cnread') == 4, 'missing post-refusal df or job')
    audit.console_read(rows, jobs[1]-1, proc, s)
    child = ['_pipe', '_fork', '_execve', 'job_start', 'job_receipt', '_wait4', '_exit']
    require([k for k in names[jobs[1]:] if k in child] == child, 'child did not run after refusal')
    numbers = Counter()
    for j, r in enumerate(rows):
        if r.key != '_unix_syscall':
            continue
        number = r.regs[25]
        target = rows[j+1]
        require(target.regs[26:28] == (number, number) and audit.DISPATCH.get(number) == target.key and r.regs[2] and
                (target.rc == 0 if number == 90 else target.regs[0] == r.regs[2] and target.regs[30] == s['syscall.ret']),
                'different syscall dispatch')
        numbers[number] += 1
    require(set(numbers) == set(audit.DISPATCH)-{55, 95, 128, 159} and numbers[274] == 1 and numbers[345] == 5 and
            numbers[42] == numbers[2] == numbers[59] == numbers[7] == numbers[1] == 2, 'wrong cold syscall population')
    return {'sysctl_error': done.rc, 'copy_bytes': copied.regs[2], 'public_status': copied.regs[1],
            'restart_allowed': False, 'reboot_calls': numbers[55], 'statfs_calls': numbers[345],
            'df_after_refusal': True, 'job_exit_after_refusal': 23, 'syscalls': numbers.total()}


def refuse(log, cpu, rec):
    report, s, pcs = rec['inputs']
    rows = ctrl.trace.rows(cpu, s, pcs)
    term = f"qemu-system-aarch64: terminating on signal 15 from pid {rec['parent_pid']} (<unknown process>)\n"
    parts = log.split(ctrl.guest.trace.PROMPT)
    require(log.count(ctrl.BANNER.decode()) == 1 and log.count('TCG-TICKET:') == 1 and
            'TCG-TICKET: generation 0\nTCG-RNG:' in log and parts[0].endswith(ctrl.guest.trace.READY+'\n') and
            parts[1:] == [ctrl.audit.ROOT_DF, 'restart\n'+ctrl.audit.REFUSED+'\n', ctrl.audit.ROOT_DF,
                          'job\nchild exited 23; boot ID verified\n', term] and
            not any(k in log for k in ('panic(cpu', 'power: normal', 'MACH Reboot', 'I/O error', 'aio failed:')),
            'not a cold generation-zero refusal on md0')
    with contextlib.redirect_stdout(io.StringIO()):
        ctrl.guest.trace.verify_startup(log, cpu, report, s, ctrl.guest.INIT, False)
    entropy = ctrl.rng.check_boot(log, cpu, report, s, ticket=True)
    boot_id = (ctrl.WORK/'md0/root/boot.id').read_bytes()
    base = ctrl.guest.trace.bootstrap_receipts(boot_id, 1)
    beats = [('init_receipt', (64, i, 1, *struct.unpack('<QQ', boot_id), 0, 0, 0)) for i in range(1, 5)]
    choice = [('init_receipt', (106, 0, 0, 4, 0, 0, 0, 0)), ('init_receipt', (107, 0, 0, 1, 0, 0, 0, 0))]
    require(ctrl.guest.trace.user_rows(cpu, pcs) == base[:-4]+beats[:2]+choice+beats[2:]+base[-4:],
            'unexpected EL0 receipt, helper or heartbeat')
    return controller(cpu, rows, s) | decision(rows, s) | {'rng': entropy, 'generation': 0, 'cpu_rows': len(rows)}


def reader(d, rec, snap, token):
    # The read-only image never receives the test RAM device. Reuse the exact XID 6
    # mount, preload, saved name, EOF and normal unmount checker from the detach pair.
    with contextlib.redirect_stdout(io.StringIO()):
        result = mount.inspect(d, 'clean', rec, snap, token)
    require((result['reads_before_controller'], result['reads'], result['writes'], result['flushes']) == (98, 304, 0, 0)
            and result['selected_xid'] == result['superblock_xid'] == 6 and result['overlay_pages'] == 31 and
            result['bytes_verified'] == 4096 and result['eof'] and result['ticks'] >= 5, 'wrong recovery readback')
    return result | {'fence_called': False, 'ticket_published': False}
