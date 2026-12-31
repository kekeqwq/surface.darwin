"""Independent qualification of the fixed two-boot receiver capture and its zero-write control.

Reads immutable private ledgers only. Never launches QEMU, rebuilds EFI or stages a disk.
"""
import contextlib
import hashlib
import io
import json
import os
import re
import struct
from pathlib import Path

import block
import virt_handoff_chain_bus as bus
import virt_handoff_chain_get as get
import virt_handoff_chain_io as ctrl
import virt_handoff_chain_vfs as vfs
from r0 import require, sha
from sources import ROOT
from virt_detach_trace import returns
from virt_handoff_xnu_trace import ticket
from virt_ticket_catalog import current, view

LEDGER = get.WORK / 'ledger-chain-get-kubmnxt5'
CONTROL = get.WORK / 'ledger-chain-control-ti5u4egv'
AUDIT = ROOT / 'build/handoff-chain-get-6qmegp6d'
CONTROL_AUDIT = ROOT / 'build/handoff-chain-control-vlmhn8qk'
GET_RECEIPT = 'f3e8e90937402d8c644693705489ab02c4d56f1bc71cc45e5d877f5b8a3529d0'
GET_DRIVER = 'd311e82f9fe20556dacf44aec553d0fdc9798454e53274698e7fba6f0347b286'
CONTROL_RECEIPT = '391fdbdd4e5423e91c5528dad5e84575838fec27ca4363fc9134ea0371732520'
CONTROL_DRIVER = '2704d92c3e758f84e81a4bc5ef78f7f12aa1a18f9a22048059fae9086336e40f'
FILES = ctrl.FILES
CHECKS = ctrl.audit.gate.CHECKS
RESET = (0x84000009, 0)
RAM = ctrl.audit.flush.RAM + '0x0'


def encoded(value):
    return json.dumps(value, indent=2, allow_nan=False).encode() + b'\n'


def capture(d, audit, receipt, driver):
    get.old.reserve()
    ctrl.xnu.span.lease.private(d)
    ctrl.xnu.span.lease.private(audit)
    require(sha(audit / 'capture.py') == driver and {p.name for p in d.iterdir()} == set(FILES),
            'wrong capture driver or ledger files')
    raw = json.loads((audit / 'receipt.json').read_bytes())
    logs = ctrl.prior.original.reset.detach.files(d, FILES)
    require(raw == {'ledger': d.name, 'logs': logs, 'capture': sha(audit / 'collect.json'),
                    'dry': sha(audit / 'dry.json'), 'qualification': False} and
            sha(audit / 'receipt.json') == receipt, 'changed capture receipt')
    dry = json.loads((audit / 'dry.json').read_bytes())
    end = json.loads((audit / 'collect.json').read_bytes())
    require(dry['exit'] == 0 and dry['phase'] == 'dry' and end['phase'] == 'collect' and
            end['exit'] == 0 and end['driver'] == driver and end['sources'] == dry['sources'] and
            json.loads((audit / 'dry.start').read_bytes()).items() <= dry.items() and
            json.loads((audit / 'collect.start').read_bytes()).items() <= end.items() and
            dry['before'] > (12 << 30) + (480 << 20) and end['before'] > (12 << 30) + (480 << 20) and
            dry['stdout'] == sha(audit / 'dry.out') and dry['stderr'] == sha(audit / 'dry.err') and
            end['stdout'] == sha(audit / 'collect.out') and end['stderr'] == sha(audit / 'collect.err') and
            (d / 'rehearsal.json').read_bytes() == (audit / 'dry.out').read_bytes(),
            'changed rehearsal or capture')
    rehearsal = json.loads((d/'rehearsal.json').read_bytes())
    require(rehearsal['sources'] == dry['sources'] and rehearsal['guest_executed'] is False and
            rehearsal['host_restage'] is False, 'rehearsal source or mode mismatch')
    return logs, rehearsal


def recording(d, dry, *, readback):
    raw = (d/'run.json').read_bytes()
    rec = json.loads(raw)
    report = rec['inputs'][0]
    execution = rec['execution']
    pid, parent = execution['qemu_pid'], execution['parent_pid']
    commands = list(get.SECOND if readback else ctrl.SECOND)
    template = get.image.template if readback else ctrl.template
    sources = get.inputs() if readback else ctrl.inputs()
    token = rec['serial_tx'][1].removeprefix('put ')
    require(raw == ctrl.encoded(rec) and pid > 0 and parent > 0 and pid != parent and
            execution == {'qemu_pid': pid, 'parent_pid': parent, 'qemu_exit': 0, 'host_signal': 'SIGTERM',
                          'sent': 6+len(commands), 'sender_prefix': execution['sender_prefix']} and
            re.fullmatch('[0-9a-f]{16}', token) and rec['serial_tx'] == ctrl.audit.requests('clean', token) and
            rec['receiver_tx'] == commands and rec['efi'] == dry['efi'] and rec['warm_argv'] == template(rec) and
            report['guest_trust_sha256'] == rec['efi']['EFI/UniXNU/Payloads/kernel.macho.trustcache'] and
            report['envelope_sha256'] == rec['efi']['EFI/UniXNU/Payloads/scratch.bin'] and
            sha(Path(rec['warm_argv'][0])) == ctrl.xnu.span.QEMU and '-no-reboot' not in rec['warm_argv'] and
            '-plugin' not in rec['warm_argv'] and ctrl.prior.digest(rec['argv']) == ctrl.prior.COMMAND and
            ctrl.prior.digest(rec['warm_argv']) == ctrl.COMMAND and dry['sources'] == sources and
            (d/'checkpoint.conf').read_bytes() == b'', 'non-canonical or changed recording')
    cpu = (d/'cpu.log').read_bytes().decode('ascii')
    require(cpu == block.unique_entries(cpu) and 'virtio_blk_handle_write' not in cpu and 'qemu_system_' not in cpu,
            'duplicate CPU entries, unexpected write or shutdown')
    return rec, token, cpu


def boots(cpu, s, pcs):
    matches = list(ticket.power.PSCI.finditer(cpu))
    calls = [(int(m[1], 16), int(m[2], 16)) for m in matches]
    require(calls == CHECKS + [RESET] + CHECKS and cpu.count('arm_psci_call') == 11 and
            cpu[matches[5].end():matches[6].start()] == '\n', 'wrong two-boot PSCI sequence')
    first, second = cpu[:matches[6].start()], cpu[matches[6].start():]
    for stream in (first, second):
        head, *packets = stream.split(' PC=')
        require(head.count('arm_psci_call') == 2 and all(
            part.count('arm_psci_call') == int(part.startswith(f'{s["_cycle_hvc"]:016x} ')) for part in packets),
            'PSCI request outside firmware or HVC packet')
    return first, second, ctrl.trace.rows(first, s | ctrl.EXTRA, pcs), ctrl.trace.rows(second, s | ctrl.EXTRA, pcs)


def startup(log, cpu, report, s, generation):
    require(report['args'].count(ctrl.ticket.CREATE) == 1 and log.count(ctrl.BANNER.decode()) == 1 and
            log.count('TCG-TICKET:') == log.count(f'TCG-TICKET: generation {generation}\nTCG-RNG:') == 1,
            'wrong firmware generation or boot arguments')
    args = report['args'].replace(ctrl.ticket.CREATE, ctrl.ticket.RESUME) if generation else report['args']
    with contextlib.redirect_stdout(io.StringIO()):
        ctrl.guest.trace.verify_startup(log, cpu, report | {'args': args}, s, ctrl.guest.INIT, True)
    return ctrl.rng.check_boot(log, cpu, report, s, ticket=True)


def shutdown(first, rows, s, pcs):
    head, tail = ctrl.audit.gate.boundaries(first, s, pcs)
    split = head.count(' PC=')
    mount, = [r.regs[0] for r in rows[:split] if r.key == '_safedounmount']
    normal = ctrl.audit.gate.shutdown(rows[split:], mount)
    signal = ctrl.audit.gate.signals(first, tail, s, 'clean')
    published = ctrl.audit.gate.publication(first, tail, s, 'clean')
    end = rows[split:]
    at = next(i for i, r in enumerate(end) if r.key == '_PEHaltRestart')
    gate = ctrl.audit.gate
    names = [r.key for r in end]
    expected_tail = (['_PEHaltRestart', '_PEHaltRestartInternal', gate.ACTION] + gate.GATES['clean'] +
                     gate.FINAL[:-3] + [ticket.FINISH, ticket.EVENT, 'ticket.finish.ret', '_cycle_hvc'])
    require(names[at:] == expected_tail and
            not set(names[:at]).intersection(set(ctrl.layout.GATES) | set(gate.FINAL) | {ticket.FINISH}) and
            end[2].key == '_reboot' and end[2].regs[30] == s['syscall.ret'] and
            all(r.psr & 0x3df == 0x204 for r in end[at:]), 'wrong normal reset branch or PSTATE')
    cb = end[at:]
    pe, internal, action, kind, ram, ready, allow, _dispatch, _invoke, finish, event, finish_ret, hvc = cb
    require(pe.frame == internal.frame != action.frame and pe.regs[30] == internal.regs[30] == ctrl.layout.BASE + 0x4b98084 and
            action.regs[30] == ctrl.layout.BASE + ctrl.layout.CALLBACK and internal.regs[1] == 0 and
            all(r.frame == action.frame and r.regs[30] == action.regs[30] for r in (kind, ram, ready, allow, _dispatch, _invoke)) and
            all(r.regs[0] == 1 for r in (pe, internal, action, kind, ram, ready, allow)) and
            [r.regs[8] for r in (ram, ready, allow)] == [0, 0, 1] and
            [r.regs[30] - ctrl.layout.BASE for r in (finish, event, finish_ret, hvc)] ==
            [0x4eeb7f4, 0x52573d4, 0x4eeb7f4, 0x4eeb804] and
            finish.frame == finish_ret.frame == hvc.frame != action.frame and
            returns(finish, finish_ret, ctrl.EXTRA['ticket.finish.ret']) == 1 and
            finish.regs[0] == finish_ret.regs[0] == 1 and hvc.regs[:2] == (gate.power.RESET, 0),
            'unconfirmed FINISH, receipt or SYSTEM_RESET')
    callback = {'global_shutdown': True, 'ready_at_gate': 1, 'callback_path': names[at+3:at+7],
                'finish_return_w0': finish_ret.rc, 'finish_return_row': len(rows)-1, 'hvc_row': len(rows)}
    require(not any(r.key in ctrl.layout.GATES for r in rows[:split]) and
            [r.rc for r in end if r.key in ('flush.ret', 'unmount.ret')] == [0]*4 and
            [line for line in tail.splitlines() if 'pci_cfg_write' in line] == [RAM] and
            not any(line.startswith('pci_nvme_') for line in tail.splitlines()) and
            not any(r.key in ctrl.layout.RETURNS for r in end) and
            not any(r.key in (ctrl.late.READ, ctrl.late.WRITE, ctrl.late.FLUSH) for r in end),
            'unexpected I/O or unmount in shutdown')
    return signal | published | callback | normal


def prefix_check(first, raw, recorded, s):
    """Bind both pre-restart checkpoints to the *same* complete CPU and serial streams."""
    mark = f' PC={s["stop.ret"]:016x} '
    head, tail = first.split(mark)
    packet, rest = tail.split(' PC=', 1)
    prefix = head + mark + packet
    prompt = ctrl.guest.trace.PROMPT.encode()
    serial, sep, _ = raw.partition(prompt+b'restart\r')
    serial += prompt
    require(sep and serial.count(prompt) == 6 and recorded == {
        'length': len(prefix), 'sha256': hashlib.sha256(prefix.encode()).hexdigest(),
        'serial_length': len(serial), 'serial_sha256': hashlib.sha256(serial).hexdigest(),
    }, 'unbound sender checkpoint')
    require('pci_nvme_' not in rest and rest.count(ctrl.sender.RESET) == 1 and
            [line for line in rest.splitlines() if 'pci_cfg_write' in line] == [RAM],
            'I/O or reset after STOP')
    return prefix


def sender(first, r1, report, s, pcs, before, token, raw, checkpoint, boot_id):
    log, ticks = ctrl.audit.serial(raw, 'clean', token)
    prefix = prefix_check(first, raw, checkpoint, s)
    hrows = ctrl.trace.rows(prefix, s | ctrl.EXTRA, pcs)
    ctrl.pre.controller(prefix, hrows, s, 'clean')
    ctrl.audit.revoke(prefix, hrows, s, 'clean')
    lifecycle = ctrl.late.lifecycle(prefix, hrows, s, 'control', ctrl.commit.fresh(), before)
    require(lifecycle.pop('successor_published') is False, 'early publication')
    bus_status = bus.controller(first, r1, s, ctrl.commit.fresh(), before, 'sender')
    require(bus_status['first_write']['cid'] == 300 and bus_status['completed_writes_ok'] == 34 and
            log.count(ctrl.guest.trace.PROMPT) == 6, 'missing sender confirmation')
    split, = [i for i, r in enumerate(r1) if r.key == 'init_receipt' and r.rc == 101]
    detach = ctrl.late.vfs(r1[:split], 'control', s)
    events = ctrl.guest.trace.user_rows(first, pcs)
    classic = [(k, regs) for k, regs in events if not (k == 'init_receipt' and regs[0] in (101, 104, 105, 106, 107))]
    ctrl.prior.store.receipts(classic, 'create', token, boot_id, ticks)
    ctrl.prior.store.user_io(first, s, pcs, 'create', 176)
    query, = [i for i, r in enumerate(r1) if r.key == 'init_receipt' and r.rc == 106]
    feedback = ctrl.pre.feedback.queries(r1[:query-7], 'clean', s)
    return (lifecycle | bus_status | shutdown(first, r1, s, pcs) | ctrl.audit.decisions(r1, s, 'clean') |
            {'feedback': feedback, 'syscalls': ctrl.audit.dispatches(r1, s, 'clean'), 'detach': detach,
             'ticks': ticks, 'job_exit_after_stop': 23, 'cpu_rows': len(r1), 'console_prompts': 6,
             'checkpoint_matches': True, 'rng': startup(log, first, report, s, 0)})


def receiver_events(rows, readback):
    events = [list(r.regs[:4]) for r in rows if r.key == ticket.EVENT]
    commits = [list(r.regs[:4]) for r in rows if r.key == ctrl.commit.EVENT]
    notes = [list(r.regs[:4]) for r in rows if r.key == ctrl.audit.NOTIFY]
    require(events == [[1, 1, 2, 292]]+[[2, 1, 8194, 581]]*readback and
            commits == [[1, 2, 0, 292]]+[[2, 2, 0, 40], [3, 26, 1, 1]]*readback and
            notes == [[1, 0, 6, 0]]+[[2, 6, 6, 0], [3, 6, 6, 0]]*readback and
            [list(r.regs[:4]) for r in rows if r.key == '_cycle_observe'] == commits,
            'unexpected receiver ticket, commit or feedback')
    apfs = [r.regs[:4] for r in rows if r.key == ctrl.late.apfs.EVENT]
    require(apfs == [(1, 0, 0, 0), (2, 144, 144, 1), (3, ctrl.c2.MD_SIZE, ctrl.commit.SIZE, 1),
                     (4, 1, 1, 1), (10, 1, 1, 0), (5, 1, 1, 0), (6, 0, 0, 1), (7, 1, 1, 1),
                     (8, 0, 0, 0), (9, 0, 0, 2), (11, 0, 0, 0)]+[(12, 0, 0, 0)]*readback,
            'unexpected receiver mount or detach')
    forbidden = (ticket.FINISH, '_cycle_invoke', '_reboot', ctrl.audit.QUERY, ctrl.audit.HANDLER,
                 '_panic', '_panic_with_options', '_native_ufs_store_write_cached', '_sp11_nvme_probe_ecam')
    require(not any(r.key in forbidden for r in rows) and
            [r.regs[:2] for r in rows if r.key == '_cycle_hvc'] == CHECKS[2:] and
            rows[-1].key == ('_select' if readback else '_cnwrite'), 'unexpected receiver end or feedback query')
    return {'ticket_events': events, 'commit_events': commits, 'feedback_events': notes}


def receiver(second, rows, report, s, pcs, before, after, token, log, boot_id, *, readback):
    rng = startup(log, second, report, s, 1)
    status = bus.controller(second, rows, s, before, after, 'get' if readback else 'control')
    events = receiver_events(rows, readback)
    user = ctrl.guest.trace.user_rows(second, pcs)
    parts = log.split(ctrl.guest.trace.PROMPT)
    require(not parts[-1] and parts[0].endswith(ctrl.guest.trace.READY+'\n') and
            'unknown command' not in log and 'panic(cpu' not in log, 'wrong receiver console')
    detach = None
    ticks = None
    if readback:
        ticks = ctrl.prior.store.console(log, 'reopen', token)
        ctrl.prior.store.receipts(user, 'reopen', token, boot_id, ticks)
        ctrl.prior.store.user_io(second, s, pcs, 'reopen', 176)
        vfs.reopen(rows, s)
        detach = vfs.unmount(rows, s)
    else:
        base = ctrl.guest.trace.bootstrap_receipts(boot_id, 1)
        beats = [('init_receipt', (64, i, 1, *struct.unpack('<QQ', boot_id), 0, 0, 0)) for i in (1, 2)]
        require(user == base[:-4]+beats+base[-4:] and parts[1:] == [
            ctrl.audit.DF+'apfs  /dev/disk1s1  rw\n', 'job\nchild exited 23; boot ID verified\n', ''] and
            token not in log and 'numMountedAPFSVolumes 0' not in log and
            not any(r.key in ('_unmount', bus.STORE_WRITE, ctrl.late.WRITE, ctrl.late.FLUSH) for r in rows) and
            after == before, 'zero-write control changed')
    return status | events | {'rng': rng, 'cpu_rows': len(rows), 'console_prompts': len(parts)-1,
                              'successor_published': False, 'ticket_finish_called': False, 'detach': detach,
                              'readback_4096_eof': readback, 'normal_unmount': readback, 'job_exit': 23, 'ticks': ticks}


def media(before, after, token, *, readback):
    seed = ctrl.commit.inputs(get.WORK)
    fresh = ctrl.commit.fresh()
    require(ctrl.commit.check_overlay(seed, fresh, before, ctrl.late.groups('control')[0]) == {165} and
            ctrl.prior.store.file_page(token, before) == 176, 'unconfirmed sender overlay')
    if readback:
        get.stable(before, after, token)
        require(ctrl.commit.check_overlay(seed, before, after, bus.receiver_plan(True)[0]) == {165},
                'unconfirmed receiver overlay')
    else:
        require(before == after, 'changed zero-write control')
    image1, bits1 = view(seed, before)
    image2, bits2 = view(seed, after)
    g1, g2 = current(image1), current(image2)
    require(g1['saved'] and g2['saved'] and not g1['temporary'] and not g2['temporary'] and
            g1['extents'] == g2['extents'] == [[165, 1, 17], [176, 1, 18]] and
            (g1['xid'], g1['catalog_xid'], bits1.bit_count()) == (6, 5, 31) and
            (g2['xid'], g2['catalog_xid'], bits2.bit_count()) == ((8, 7, 56) if readback else (6, 5, 31)),
            'unexpected APFS graph')
    return {'graphs': {'sender': g1, 'receiver': g2}, 'bitmap_pages': [bits1.bit_count(), bits2.bit_count()],
            'ticket_window_sha256': [ctrl.ticket.window(x).hex() for x in (before, after)],
            'medium_sha256': [hashlib.sha256(x).hexdigest() for x in (before, after)]}


def qualify(*, readback):
    require(type(readback) is bool and os.geteuid() != 0, 'non-root fixed captures only')
    if readback:
        d, audit, receipt, driver = LEDGER, AUDIT, GET_RECEIPT, GET_DRIVER
    else:
        d, audit, receipt, driver = CONTROL, CONTROL_AUDIT, CONTROL_RECEIPT, CONTROL_DRIVER
    logs, dry = capture(d, audit, receipt, driver)
    rec, token, cpu = recording(d, dry, readback=readback)
    report, s, pcs = rec['inputs']
    first, second, r1, r2 = boots(cpu, s, pcs)
    before = ctrl.prior.store.read_snapshot(d/'sender.zlib')
    after = ctrl.prior.store.read_snapshot(d/'snapshot.zlib')
    boot_id = ((get.image.BUILD if readback else ctrl.WORK)/'md0/root/boot.id').read_bytes()
    raw = (d/'serial.log').read_bytes()
    first_log, sep, last = raw.rpartition(ctrl.BANNER)
    execution = rec['execution']
    end = f"qemu-system-aarch64: terminating on signal 15 from pid {execution['parent_pid']} (<unknown process>)\n"
    second_log = (sep+last).decode('ascii', 'replace').replace('\r', '')
    require(sep and first_log.count(ctrl.BANNER) == 1 and second_log.endswith(end) and
            second_log.count('qemu-system-aarch64:') == 1, 'wrong boot or host termination')
    first_result = sender(first, r1, report, s, pcs, before, token, first_log, execution['sender_prefix'], boot_id)
    second_result = receiver(second, r2, report, s, pcs, before, after, token, second_log.removesuffix(end),
                             boot_id, readback=readback)
    require(first_result['candidate_sha256'] == second_result['claim_sha256'],
            'different sender and receiver disk claims')
    result = media(before, after, token, readback=readback) | {
        'manifest': rec['manifest'], 'kernel_sha256': report['sha256'],
        'trustcache_bundle_sha256': report['guest_trust_sha256'], 'envelope_sha256': report['envelope_sha256'],
        'capture_sha256': receipt, 'capture_driver_sha256': driver, 'efi': rec['efi'], 'fields': rec['fields'],
        'receiver_commands': rec['receiver_tx'],
        'psci': [[int(a, 16), int(b, 16)] for a, b in ticket.power.PSCI.findall(cpu)],
        'reset_byte_offset': len(first)-len(ctrl.sender.RESET)-1, 'receiver_byte_offset': len(first),
        'logs': logs, 'qemu_pid': execution['qemu_pid'], 'host_signal': 'SIGTERM', 'qemu_exit': 0,
        'sender': first_result, 'receiver': second_result, 'second_firmware_boot': True,
        'next_generation_takeover': True, 'receiver_first_write_observed': second_result['first_write'] is not None,
        'receiver_normal_shutdown': False,
    }
    require(token.encode() not in encoded(result) and capture(d, audit, receipt, driver) == (logs, dry),
            'private challenge or changed archive')
    return result


if __name__ == '__main__':
    print(encoded(qualify(readback=True)).decode(), end='')
