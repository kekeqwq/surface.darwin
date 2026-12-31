"""Read the two fixed preflight guest traces. Separate HVC entry from the QEMU PSCI request."""
from pathlib import Path

import virt_preflight_verify as pre
from r0 import require, sha
from virt_handoff_xnu_io import CASES, POINTS, RETURN, WORK, layout
from virt_preflight_verify import (
    audit,
    commit,
    data,
    gate,
    guest,
    late,
    rng,
    store,
    ticket,
    trace,
)

RET = 'ticket.finish.ret'
RESET = ('arm_psci_call PSCI Call x0=0x0000000084000009 x1=0x0000000000000000 '
         'x2=0x0000000000000000 x3=0x0000000000000000 cpuid=0x0')
MARKS = tuple(f'@handoff {i} {name} {pos:08x} {op:08x} {value:08x}' for i, (pos, op, name, value) in enumerate(POINTS))


def events(cpu, case, s):
    """Check every byte outside the four terminal CPU register packets in its original position."""
    require(case in CASES and cpu.endswith('\n') and '\r' not in cpu and cpu.count('@handoff') == len(MARKS) and
            cpu.count('pci_cfg_write ') == 276 and 'virtio_blk_handle_write' not in cpu and 'qemu_system_' not in cpu,
            'wrong guest, plugin, PCI timeline, VM action or FAT write')
    fs = f' PC={s[ticket.FINISH]:016x} '
    before, tail = cpu.split(fs)
    parts = (fs+tail).split(' PC=')[1:]
    expected = [(*MARKS[:5], gate.ARM+'0x0', *MARKS[5:8]), (), MARKS[8:9], MARKS[9:]+(RESET,)*(case == 'request')]
    require('@handoff' not in before and len(parts) == 4, 'missing or extra terminal CPU checkpoint')
    for part, address, markers in zip(parts, (s[ticket.FINISH], s[ticket.EVENT], RETURN, s['_cycle_hvc']), expected,
                                      strict=True):
        lines = part.splitlines()
        require(len(lines) == 12+len(markers) and lines[0].startswith(f'{address:016x} X00=') and
                lines[11].startswith('PSTATE=') and tuple(lines[12:]) == markers,
                f'out-of-order event, PCI write or HVC at {address:#x}')
    # Two initial firmware calls, then three feature queries. The latter's
    # wrappers reach HVC in both arms. RESET is not a fourth query.
    calls = [(int(a, 16), int(b, 16)) for a, b in gate.power.PSCI.findall(cpu)]
    require(calls == gate.CHECKS+[(gate.power.RESET, 0)]*(case == 'request') and len(calls) == cpu.count('arm_psci_call')
            and before.count('arm_psci_call') == 5, 'missing capability query or extra power call')
    chunks = before.split(f' PC={s["_cycle_hvc"]:016x} ')
    require([v.count('arm_psci_call') for v in chunks] == [2, 1, 1, 1] and
            [v[:2] for v in data.records(before, s, '_cycle_hvc')] == gate.CHECKS[2:], 'unmatched initial wrapper')
    return {'psci_calls': len(calls), 'psci_reset_requested': case == 'request', 'hvc_instruction_callback': True,
            'ticket_mse_cleared_at_dispatch': True, 'valid_word_readback': True, 'command_readback': 0,
            'event_sequence': [row[2] for row in POINTS]}


def continuation(end, s):
    require([r.key for r in end[-4:]] == [ticket.FINISH, ticket.EVENT, RET, '_cycle_hvc'] and
            sum(r.key == RET for r in end) == 1, 'wrong immediate FINISH continuation')
    entry, event, returned, wrapper = end[-4:]
    require(trace.returns(entry, returned, RETURN) == 1 and returned.regs[0] == 1 and returned.regs[30] == RETURN and
            entry.regs[0] == 1 and entry.frame == returned.frame == wrapper.frame and entry.sp == event.sp+0x60 and
            event.regs[:4] == (3, 0, 1, 1) and wrapper.regs[:2] == (gate.power.RESET, 0) and
            entry.regs[19] == returned.regs[19] == wrapper.regs[19] == gate.power.RESET,
            'unconfirmed FINISH result, request, registers or frame')
    # The original verifier did not trace this one continuation. Check it
    # above before using the prior callback verifier on the original sites.
    result = pre.restart_callback(end[:-2]+end[-1:], s)
    return result | {'ticket_finish_called': True, 'finish_return_w0': returned.rc, 'successor_published': True}


def shutdown(cpu, rows, s, pcs, case):
    head, tail = gate.boundaries(cpu, s, pcs)
    split, = [i for i, r in enumerate(rows) if r.key == 'init_receipt' and r.rc == 101]
    mount, = [r.regs[0] for r in rows if r.key == '_safedounmount']
    end = rows[split:]
    require(split == head.count(' PC=') and tail.count('arm_psci_call') == int(case == 'request') and
            not any(r.key in layout.GATES or r.key == RET for r in rows[:split]) and
            [line for line in tail.splitlines() if 'pci_cfg_write' in line] == [gate.ARM+'0x0'] and
            not any(tag in tail for tag in ('pci_nvme_', gate.CTRL, 'virtio_rng_')) and
            [r.rc for r in end if r.key in ('flush.ret', 'unmount.ret')] == [0]*4 and
            not any(r.key in layout.RETURNS or r.key in (late.READ, late.WRITE, late.FLUSH, audit.flush.PARSE,
                    audit.RELEASE, audit.QUERY, audit.HANDLER, audit.COPY, audit.NOTIFY, gate.SPIN) for r in end),
            'unexpected I/O, decision, forced reboot or gate in shutdown')
    tickets = [list(r) for r in data.records(cpu, s, ticket.EVENT)]
    require(tickets == [[1, 0, 1, 292], [2, 0, 8194, 556], [3, 0, 1, 1]] and
            [r[0] for r in data.records(cpu, s, ticket.FINISH)] == [1] and
            [r[:3] for r in data.records(cpu, s, '_sp11_power_dispatch')] == [(1, 1, 1)] and
            [r[0] for r in data.records(cpu, s, '_cycle_invoke')] == [gate.power.RESET], 'unexpected ticket or dispatch')
    result = gate.shutdown(end, mount) | continuation(end, s) | {'ticket_events': tickets}
    if case == 'request':
        # On the control, independently run the original request-only checks.
        normal = gate.signals(cpu, tail, s, 'clean') | gate.publication(cpu, tail, s, 'clean')
        require(gate.spin_records(cpu, s[gate.SPIN], 'clean') == 0 and normal.items() <= (
            result | events(cpu, case, s)).items(), 'control did not reach the unaltered request path')
    return head, result


def inspect(d: Path, case, token, rec):
    require(case in CASES and d.name == case, 'wrong guest')
    log, ticks = audit.serial((d/'serial.log').read_bytes(), 'clean', token)
    cpu = (d/'cpu.log').read_bytes().decode('ascii')
    report, s, pcs = rec['inputs']
    require(cpu == pre.block.unique_entries(cpu) and RET not in s and RETURN not in (s | pcs).values() and
            sha(WORK/'tree/.cache/xnu-work/bsd/dev/arm/systemcalls.c') == pre.SYSTEMCALLS, 'duplicate CPU or source drift')
    events_seen = events(cpu, case, s)
    rows = trace.rows(cpu, s | {RET: RETURN}, pcs)
    decisions = audit.decisions(rows, s, 'clean') | audit.dispatches(rows, s, 'clean')
    head, power = shutdown(cpu, rows, s, pcs, case)
    initial = rows[:head.count(' PC=')]
    guest.trace.verify_startup(log, head, report, s, guest.INIT, True)
    entropy = rng.check_boot(log, head, report, s, ticket=True)
    release = audit.revoke(head, initial, s, 'clean')
    bus = pre.controller(head, initial, s, 'clean')
    before, after = commit.fresh(), store.read_snapshot(d/'snapshot.zlib')
    lifecycle = late.lifecycle(head, initial, s, 'control', before, after)
    vfs = late.vfs(initial, 'control', s)
    require(lifecycle.pop('successor_published') is False, 'early publication')
    lifecycle['ticket_before_request'] = lifecycle.pop('ticket_events')
    volume = trace.medium('clean', token, before, after)
    users = pre.users(head, initial, s, pcs, token, ticks, 'clean')
    return (decisions | power | release | bus | lifecycle | vfs | volume | users | events_seen |
            {'rng': entropy, 'cpu_rows': len(rows), 'raw_duplicates': 0})
