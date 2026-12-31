"""Audit syscall 55 through the ticket power callback; rejection must return to XNU's self-branch."""
import virt_reset_layout as layout
from r0 import require
from virt_detach_io import BASE, commit, data, guest
from virt_reset_trace import ARM, CASES, CTRL, TICKETS, power, ticket

ACTION = '_cycle_action'
SPIN = 'halt.spin'
CHECKS = [(0x80000000, 0), (0x84000050, 0), (0x84000000, 0), (0x8400000a, power.OFF), (0x8400000a, power.RESET)]


def shutdown(rows, mount):
    names = [r.key for r in rows]
    start = power.PATH[:power.PATH.index(ACTION)+1]
    require(names[:3] == ['init_receipt', '_unix_syscall', '_reboot'] and
            rows[0].regs[:8] == (101, 0, 1, 0, 0, 0, 0, 0) and rows[2].regs[26:28] == (55, 55) and
            tuple(k for k in names if k in start) == start and 'syscall.ret' not in names,
            'missing or repeated normal reboot or syscall returned')

    def records(name):
        return [r.regs for r in rows if r.key == name]

    require(records('_mac_system_check_reboot')[0][1] == 0 and records('_reboot_kernel')[0][:2] == (0, 0) and
            [r[:2] for r in records('_IOSystemShutdownNotification')] == [(0, i) for i in range(3)] and
            all([r[0] for r in records(k)] == [1, 0] for k in ('_proc_shutdown', '_vfs_unmountall')) and
            records('_sync')[0][:3] == (0, 0, 0) and records('_host_reboot')[0][1] == 0 and
            all(records(k)[0][0] == 1 for k in ('_halt_all_cpus', '_PEHaltRestart', '_PEHaltRestartInternal', ACTION)),
            'quick or nosync path, wrong notifications or wrong reset action')
    mounts = [r[:2] for r in records('_dounmount')]
    require(mount and len({mount, *(mp for mp, _ in mounts)}) == 3 and
            mounts == [r[:2] for r in records('_VFS_UNMOUNT')] and all(mp and flags == 0x80000 for mp, flags in mounts),
            'system unmount targeted the APFS fixture or wrong flags')
    return {'syscall_reboot': 55, 'how': 0, 'global_forced_mounts': 2, 'scratch_forced': False, 'normal_sync': True}


def signals(cpu, tail, s, case):
    good = case == 'clean'
    calls = [(int(a, 16), int(b, 16)) for a, b in power.PSCI.findall(cpu)]
    require(case in CASES and calls == CHECKS+[(power.RESET, 0)]*good and cpu.count('arm_psci_call') == len(calls)
            and tail.count('arm_psci_call') == int(good) and 'virtio_blk_handle_write' not in cpu and
            not any(tag in tail for tag in ('pci_nvme_', CTRL, 'virtio_rng_')), 'wrong PSCI or post-stop I/O')
    windows = cpu.split(f' PC={s["_cycle_hvc"]:016x} ')
    require(windows[0].count('arm_psci_call') == 2 and len(windows) == len(calls)-1 and
            all(w.count('arm_psci_call') == 1 for w in windows[1:]) and
            [r[:2] for r in data.records(cpu, s, '_cycle_hvc')] == calls[2:] and
            [line for line in tail.splitlines() if line.startswith(ARM)] == [ARM+'0x0']*good,
            'PSCI call outside HVC or wrong ticket PCI decode')
    return {'psci_calls': len(calls), 'psci_reset_requested': good, 'ticket_mse_cleared_at_dispatch': good}


def boundaries(cpu, s, pcs):
    key = f' PC={pcs["init_receipt"]:016x} X00={101:016x} '
    head, tail = cpu.split(key)
    tail = key+tail
    user = guest.trace.user_rows(cpu, pcs)
    require(user[-1] == ('init_receipt', (101, 0, 1, 0, 0, 0, 0, 0)) and
            len(data.records(head, s, '_cycle_install')) == 1 and len(data.records(head, s, commit.STOP)) == 1 and
            not any(data.records(head, s, k) for k in ('_reboot', '_reboot_kernel', ACTION, ticket.FINISH)) and
            not any(data.records(cpu, s, k) for k in ('_sp11_power_install_platform', '_sp11_psci_invoke',
                '_IOSetRecoveryBoot', '_panic', '_panic_with_options', '_panic_trap_to_debugger', '_load_dylinker',
                '_cs_invalid_page')) and not any(data.records(tail, s, k) for k in
                (ticket.IN, ticket.OUT, commit.FENCE, commit.EVENT, commit.STOP, '_cycle_observe', data.REQUEST)),
            'wrong reboot request boundary, board call, panic or new I/O')
    return head, tail


def publication(cpu, tail, s, case):
    good = case == 'clean'
    tickets = [list(v) for v in data.records(cpu, s, ticket.EVENT)]
    require(case in CASES and tickets == TICKETS[case]+[[3, 0, 1, 1]]*good and
            [r[0] for r in data.records(cpu, s, ticket.FINISH)] == [1]*good and
            [r[:3] for r in data.records(cpu, s, '_sp11_power_dispatch')] == [(1, 1, 1)]*good and
            [r[0] for r in data.records(cpu, s, '_cycle_invoke')] == [power.RESET]*good,
            'unexpected dispatch or handoff')
    if good:
        def pc(k):
            return f' PC={s[k]:016x} '
        require(tail.index(pc('_cycle_invoke')) < tail.index(pc(ticket.FINISH)) < tail.index(ARM+'0x0') <
                tail.index(pc(ticket.EVENT)) < tail.index(pc('_cycle_hvc')) < tail.index('arm_psci_call'),
                'wrong publication order')
    return {'ticket_events': tickets, 'successor_published': good, 'ticket_finish_called': good}


GATES = {
    'eio': ['gate.type', 'gate.ram', 'gate.deny'],
    'late': ['gate.type', 'gate.ram', 'gate.ready', 'gate.other', 'gate.deny'],
    'clean': ['gate.type', 'gate.ram', 'gate.ready', 'gate.allow'],
}
FINAL = ['_sp11_power_dispatch', '_cycle_invoke', ticket.FINISH, ticket.EVENT, '_cycle_hvc']


def spin_records(raw, pc, case):
    """Count before duplicate-TB coalescing. No elapsed-time claim from the number of entries."""
    key = f' PC={pc:016x} '
    parts = raw.split(key)[1:]
    require(case in CASES and raw and 'qemu_system_' not in raw, 'unexpected VM power action')
    if case == 'clean':
        require(not parts and power.PSCI.fullmatch(raw.splitlines()[-1]) and
                power.PSCI.findall(raw)[-1] == ('0000000084000009', '0000000000000000'), 'not the terminal HVC')
    else:
        require(len(parts) >= 3 and len(set(parts)) == 1 and parts[0].startswith('X00=00000000ffffffff ') and
                parts[0].count('PSTATE=') == 1 and ' EL1t ' in parts[0] and ' PC=' not in parts[0],
                'missing, changing or non-terminal XNU halt-loop snapshots')
    return len(parts)


def gate(rows, s, case):
    """Inspect each stage's incoming registers. X8 at gate.ram is the *previous* scratch load."""
    require(case in CASES, 'unknown restart gate')
    good = case == 'clean'
    path = ['_PEHaltRestart', '_PEHaltRestartInternal', ACTION]+GATES[case]+(FINAL if good else [SPIN])
    names = [r.key for r in rows]
    pe = names.index('_PEHaltRestart')
    require(rows[2].key == '_reboot' and rows[2].regs[30] == s['syscall.ret'] and names[pe:] == path and
            not set(names[:pe]).intersection(set(layout.io.POINTS) | set(FINAL)) and
            all(r.psr & 0x3df == 0x204 for r in rows[pe:]), 'wrong restart path or PSTATE')
    call, internal, action = rows[pe:pe+3]
    require(call.frame == internal.frame and call.regs[30] == internal.regs[30] == s[SPIN] and
            action.frame != call.frame and action.regs[30] == BASE+layout.CALLBACK_LR and
            call.regs[0] == internal.regs[0] == action.regs[0] == 1 and internal.regs[1] == 0,
            'not the original PE restart callback')
    branch = rows[pe+3:pe+3+len(GATES[case])]
    require(all(r.frame == action.frame and r.regs[30] == action.regs[30] and r.regs[0] == 1 for r in branch) and
            branch[1].regs[8] == 0, 'other invocation or APFS scratch still attached')
    faults = branch[2].regs[8]
    ready = None if case == 'eio' else branch[3].regs[8]
    require(faults == 8*(case == 'eio') and (ready is None or ready == int(good)) and
            branch[-1].regs[8] == (faults if ready is None else ready), 'wrong failure counter or readiness')
    if good:
        dispatch, invoke, finish, event, hvc = rows[-5:]
        require(dispatch.frame == invoke.frame == action.frame and
                dispatch.regs[30] == invoke.regs[30] == action.regs[30] and
                finish.regs[30] == BASE+layout.io.INVOKE+0x40 and event.regs[30] == BASE+layout.EVENT_LR and
                hvc.regs[30] == BASE+layout.io.INVOKE+0x50 and finish.frame == hvc.frame,
                'ticket was not finalized from the reset dispatch')
    else:
        require(rows[-1].frame == call.frame and rows[-1].regs[0] == 0xffffffff,
                'rejection did not return -1 to the XNU halt loop')
    return {'callback_path': GATES[case], 'ram_failures_at_gate': faults, 'ready_at_gate': ready,
            'pe_return_signed_w0': None if good else -1, 'returned_to_halt_loop': not good}
