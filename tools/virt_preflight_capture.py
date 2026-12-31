"""Read the fixed preflight capture. No staging, qualification, VM or output-file creation."""
import contextlib
import json
import os
import sys
from pathlib import Path

import apfs
import virt_preflight_verify as verify
import virt_reset_evidence as reset
from r0 import require, sha
from sources import ROOT
from virt_preflight_verify import CASES, FILES, WORK, io, layout, private_bytes, trace

AUDIT = ROOT/'build/feedback-audit-tGTPWgwm/preflight-CQP5EOBD'
LEDGER = WORK/'ledger-preflight-s5socad7'
CAPTURE = 'bea57350c6e7b012fc87656271b89531d0ccf0a0e2f1121231c27c2054512136'
DRIVER = 'f120a97c2a16ffbe274d42b5820c3c41524b60fa1c32bc1fd4f91c8e93238ddb'
REHEARSAL = '7223b6f0c7d170e2de708369b50ca1f1f0ef0b12ba6c2346f74930b10b8a221d'
STORE = '0fb0f96da0415bb771f9bf28b6cb40963951baf6c2f0697969d8ad54ac105e2f'
PIDS = {'flush': 3059, 'clean': 3913}


def receipt():
    io.private(LEDGER)
    for d in (AUDIT, AUDIT/'source-at-capture'):
        require(d.resolve() == d and d.is_dir() and d.stat().st_uid == os.getuid() and d.stat().st_mode & 511 == 0o700,
                'not the private capture directory')
    raw = private_bytes(AUDIT/'capture.json')
    require(apfs.hash_bytes(raw) == CAPTURE, 'wrong preflight capture')
    c = json.loads(raw)
    require(c['capture_only'] is True and c['exit'] == 0 and c['ledger'] == LEDGER.name and
            c['manifest'] == layout.MANIFEST == sha(WORK/'preflight.json') and c['tool_sha256'] == sha(Path(io.__file__))
            and c['driver'] == DRIVER == sha(AUDIT/'capture.py') and c['rehearsal_sha256'] == REHEARSAL ==
            sha(AUDIT/'rehearsal.json') and c['free_before'] > (12 << 30)+(400 << 20), 'incomplete capture')
    frozen = {Path(k).name: h for k, h in c['sources'].items()}
    require(len(frozen) == len(c['sources']) == 13 and frozen == io.original.reset.detach.files(
        AUDIT/'source-at-capture', frozen) and all(sha(ROOT/k) == h for k, h in c['sources'].items()), 'source drift')
    prior = private_bytes(AUDIT/'store.before-cli')
    marker = b'\ndef main():'
    store = (ROOT/'tools/virt_darwin_store.py').read_bytes()
    require(apfs.hash_bytes(prior) == STORE and store.count(marker) == prior.count(marker) == 1 and
            store.partition(marker)[0] == prior.partition(marker)[0], 'non-CLI changes to capture or replay')
    stage = json.loads(private_bytes(AUDIT/'rehearsal.json'))
    require(stage == {'manifest': layout.MANIFEST, 'efi': io.expected_efi(), 'argv_sha256': io.COMMAND,
                      'commands': {'flush': 9, 'clean': 6}, 'guest_executed': False}, 'different rehearsal')
    controls = private_bytes(LEDGER/'controls.json')
    require(controls == json.dumps(verify.CONTROL, indent=2, sort_keys=True).encode() and
            apfs.hash_bytes(controls) == c['controls_sha256'] == io.references()['writer']['results']['controls_sha256']
            and c['logs'] == {k: io.original.reset.detach.files(LEDGER/k, FILES) for k in CASES}, 'capture changed')
    return c


def response(rows, proc, s, beat):
    """One decision's output. A refusal must lead to a full second command, including its output.

    Each volume() uses six say() calls. The thirteenth write is the next prompt.
    select sleeps use continuations: check entry but never invent a return from an adjacent syscall.
    """
    good = beat is None
    write = ['_unix_syscall', '_write', '_cnwrite', 'syscall.ret']
    sleep = ['_unix_syscall', '_select']
    pid = ['_unix_syscall', '_getpid', 'syscall.ret']
    read = ['init_receipt', '_unix_syscall', '_read', '_cnread', 'syscall.ret']
    volume = ['_unix_syscall', '_statfs64', 'syscall.ret']+write*6
    names = write if good else write*2+sleep+pid*2+read+volume*2+write+sleep
    require([r.key for r in rows] == names, 'incomplete response or wrong command after decision')
    if not good:
        require([r.regs[:3] for r in rows if r.key == 'init_receipt'] == [(64, beat, 1)], 'wrong df heartbeat')
    numbers = {'_read': 3, '_write': 4, '_getpid': 20, '_select': 93, '_statfs64': 345}
    for i, call in enumerate(rows):
        if call.key not in numbers:
            continue
        number = numbers[call.key]
        require(rows[i-1].regs[2] == call.regs[0] == proc != 0 and rows[i-1].regs[25] == number and
                call.regs[26:28] == (number, number) and call.regs[30] == s['syscall.ret'], 'other process or syscall')
        if number != 93:
            ret = rows[i+(2 if number in (3, 4) else 1)]
            require(trace.returns(call, ret, s['syscall.ret']) == 0, 'unsuccessful syscall after decision')
    return {'df_heartbeat': beat, 'console_read_ok': names.count('_cnread'), 'statfs_ok': names.count('_statfs64'),
            'console_write_ok': names.count('_cnwrite'), 'rows': len(names)}


def windows(rows, s, case):
    """Additional fixed-run observations, not general constraints on future scheduling."""
    require(case in CASES, 'wrong capture arm')
    proc, = [r.regs[0] for r in rows if r.key == '_unmount']
    decisions = [i for i, r in enumerate(rows) if r.key == 'init_receipt' and r.rc == 107]
    if case == 'clean':
        one, = decisions
        end, = [i for i, r in enumerate(rows) if r.key == 'init_receipt' and r.rc == 101]
        return [response(rows[one+1:end], proc, s, None)]
    one, two = decisions
    # The next restart has its own two PID checks, heartbeat, read, query, and decision.
    # Split at the second select, not at the next restart's console read.
    _, last_sleep = [i for i in range(one+1, two) if rows[i].key == '_select']
    boundary = last_sleep+1
    again = rows[boundary:two]
    require([r.key for r in again[:6]] == ['_unix_syscall', '_getpid', 'syscall.ret']*2 and
            len(again) == 6+5+7+7 and again[6].key == 'init_receipt' and again[6].regs[:3] == (64, 8, 1),
            'no fresh restart between refusals')
    for i in (1, 4):
        require(again[i].regs[0] == proc and trace.returns(again[i], again[i+1], s['syscall.ret']) == 0,
                'PID check failed between refusals')
    return [response(rows[one+1:boundary], proc, s, 7), response(rows[two+1:], proc, s, 9)]


def inspect_pair():
    """Correlate pinned raw bytes only. Never write verified.json or execute recorded arguments."""
    c = receipt()
    common = None
    boots, replies = {}, {}
    for case in CASES:
        d = LEDGER/case
        raw = private_bytes(d/'run.json')
        rec = json.loads(raw)
        require(json.dumps(rec, indent=2).encode() == raw, 'noncanonical or duplicate recording fields')
        execution = rec.pop('execution')
        pid = execution.pop('qemu_pid')
        token = rec['serial_tx'][1].removeprefix('put ')
        shared = io.common(rec, case, token)
        _, s, pcs = rec['inputs']
        io.transport(rec['argv'], s, pcs, rec['fields'])
        require(pid == PIDS[case] and (common is None or shared == common) and rec['efi'] == io.expected_efi() and
                private_bytes(d/'checkpoint.conf') == io.CONFIG[case].encode(), 'wrong captured recipe or process')
        common = shared
        cpu = (d/'cpu.log').read_text()
        require(cpu == verify.block.unique_entries(cpu) and cpu.count('pci_cfg_write ') == 276,
                'this pair had no duplicate checkpoints and exactly 276 PCI config writes per guest')
        rows = trace.rows(cpu, s, pcs)
        boot = verify.inspect(d, case, token, rec)
        replies[case] = windows(rows, s, case)
        require(boot['cpu_rows'] == len(rows) and boot['unix_dispatches'] == (200 if case == 'flush' else 152) and
                boot['heartbeats'] == (9 if case == 'flush' else 6) and boot['ticks'] == 5, 'different capture')
        boots[case] = boot | {'logs': c['logs'][case], 'qemu_pid': pid, 'execution': execution}
    verify.compare(boots)
    snapshots = [verify.store.read_snapshot(LEDGER/k/'snapshot.zlib') for k in CASES]
    require(all(apfs.hash_bytes(snap) == boots[k]['output'] for k, snap in zip(CASES, snapshots, strict=True)) and
            c == receipt(), 'unstable capture')
    return boots, verify.last.differences(*snapshots), replies


def observation():
    """Independent raw audit, deliberately distinct from the EFI rebuild and CLI replay."""
    with contextlib.redirect_stdout(sys.stderr):
        boots, comparison, replies = inspect_pair()
    c = receipt()
    xnu = reset.XNU | {'bsd/dev/arm/systemcalls.c': verify.SYSTEMCALLS}
    require(all(sha(WORK/'tree/.cache/xnu-work'/name) == pin for name, pin in xnu.items()), 'different XNU sources')
    require(verify.audit.AFTER == ['df', 'restart', 'df'], 'changed followup sequence')
    doc = {
        'scope': 'Two private single-core TCG guests. Raw capture audit only, not EFI reconstruction or qualification.',
        'ledger': str(LEDGER.relative_to(ROOT)), 'capture_sha256': CAPTURE, 'capture_exit': c['exit'],
        'capture_driver_sha256': DRIVER, 'rehearsal_sha256': REHEARSAL, 'capture_sources': c['sources'],
        'observer_sha256': sha(Path(__file__)), 'xnu_sources': xnu, 'store_before_cli_sha256': STORE,
        'manifest_sha256': layout.MANIFEST, 'efi': io.expected_efi(), 'argv_sha256': io.COMMAND,
        'site_map_sha256': io.SITES, 'firmware_pci_sha256': verify.FIRMWARE_PCI,
        'original_restart_sha256': io.PIN, 'last_flush_sha256': io.original.REFERENCES['last-flush'],
        'host_command_exit_codes': verify.CONTROL, 'controls_sha256': c['controls_sha256'], 'rules': io.CONFIG,
        'boots': boots, 'comparison': comparison, 'after_decisions': replies,
        'common_serial_prefix_length': 6, 'refused_followups': verify.audit.AFTER, 'no_reboot': True,
        'terminal_bus_sha256': apfs.hash_bytes('\n'.join(verify.audit.flush.TERMINAL).encode()),
        'response_scope': 'PID 1 dispatch through syscall return and complete serial response. No select return inferred.',
        'recipe_rebuilt_in_this_audit': False, 'qualification_issued_by_this_audit': False,
        'guest_executed_in_capture': True, 'second_firmware_boot': False, 'guest_reboot_completed': False,
        'cold_mount_tested': False, 'physical_power_loss': False, 'writable_cold_resume': False,
        'hardware_execution': False, 'usb_staged': False, 'install_ready': False, 'erase_authorized': False,
    }
    text = json.dumps(doc, sort_keys=True, indent=2)+'\n'
    for case in CASES:
        token = json.loads(private_bytes(LEDGER/case/'run.json'))['serial_tx'][1].removeprefix('put ')
        require(len(token) == 16 and not any(k in text for k in (token, 'put ', '/Users/', 'random-seed', 'serial_tx')),
                'private input in observation')
    return text


if __name__ == '__main__':
    require(len(sys.argv) == 1, 'no input options')
    sys.stdout.write(observation())
