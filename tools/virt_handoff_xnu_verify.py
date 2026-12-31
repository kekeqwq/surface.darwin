"""Reconcile the handoff pair. The cut has a real FINISH return and no terminal PSCI call."""
import contextlib
import json
import os
import sys
import tempfile
from pathlib import Path

import virt_handoff_xnu_io as io
import virt_handoff_xnu_trace as trace
from r0 import require, sha
from virt_handoff_xnu_io import CASES, EXIT, PLUGIN, POINTS, WORK, layout, old, prior
from virt_preflight_verify import last, private_bytes, store

HANDOFF = {'event_sequence', 'valid_word_readback', 'raw_duplicates', 'hvc_instruction_callback',
           'finish_return_w0', 'command_readback'}
VARIABLE = {'output', 'entry_sp_mod16', 'psci_calls', 'psci_reset_requested', 'cpu_rows', 'qemu_pid', 'logs', 'execution'}


def encoded(record):
    return json.dumps(record, sort_keys=True, indent=2, allow_nan=False).encode()


def saved_inputs(ledger, *, rebuild):
    require(type(rebuild) is bool and os.geteuid() != 0, 'non-root only')
    prior.trial.private(WORK)
    io.span.lease.private(ledger)
    require(ledger.parent == WORK and ledger.name.startswith(io.PREFIX), 'not a handoff ledger')
    raw = private_bytes(ledger/'rehearsal.json')
    sources = io.inputs()
    record = {'sources': sources, 'plugin_sha256': io.BINARY, 'preflight_sha256': io.PIN,
              'manifest': layout.MANIFEST, 'guest_build_changed': False, 'efi': prior.expected_efi(),
              'observer_builds': 2, 'qemu_sha256': io.span.QEMU, 'return_site': io.RETURN,
              'points': len(POINTS), 'argv_sha256': io.COMMANDS, 'guest_executed': False}
    plugin = private_bytes(ledger/PLUGIN)
    require(raw == encoded(record) and prior.apfs.hash_bytes(plugin) == io.BINARY and
            sha(WORK/'preflight.json') == layout.MANIFEST, 'changed guest or observer')
    if rebuild:
        binary, built = io.twins()
        require(binary == plugin and encoded(built | {'argv_sha256': io.COMMANDS, 'guest_executed': False}) == raw,
                'recompiled observer or sources differ')
    return record


def arm(d, case, binary):
    require(case in CASES and d.name == case, 'unknown handoff guest')
    hashes = prior.original.reset.detach.files(d, prior.FILES)
    saved = private_bytes(d/'run.json')
    rec = json.loads(saved)
    execution = rec.pop('execution')
    observed = rec.pop('observer_argv')
    pid = execution['qemu_pid']
    expected = {'qemu_exit': EXIT[case], 'qemu_pid': pid, 'sent': 6, 'host_signal': None}
    token = rec['serial_tx'][1].removeprefix('put ')
    require(type(pid) is int and pid > 0 and private_bytes(d/'checkpoint.conf') == b'' and
            rec['serial_tx'] == prior.audit.requests('clean', token) and rec['efi'] == prior.expected_efi() and
            observed == io.template(rec, case) and
            saved == json.dumps(rec | {'observer_argv': observed, 'execution': expected}, indent=2).encode(),
            'wrong execution, recording, disk rule or transport')
    if binary is not None:
        old.reserve()
        with tempfile.TemporaryDirectory(dir=WORK) as name:
            rebuilt = io.stage(Path(name), token, binary)
        require(encoded(rec) == encoded(rebuilt), 'different independent EFI reconstruction')
    with contextlib.redirect_stdout(sys.stderr):
        boot = trace.inspect(d, case, token, rec)
    require(hashes == prior.original.reset.detach.files(d, prior.FILES), 'unstable recording')
    boot = json.loads(encoded(boot)) | {'qemu_pid': pid, 'execution': expected, 'logs': hashes}
    return rec, boot


def compare(boots):
    """Require both new guests to pass all the measured healthy invariants independently."""
    require(sha(io.REFERENCE) == io.PIN and set(boots) == set(CASES), 'missing pair or different baseline')
    baseline = json.loads(io.REFERENCE.read_bytes())['results']['boots']['clean']
    unchanged = {k: v for k, v in baseline.items() if k not in VARIABLE}
    require(len({r['qemu_pid'] for r in boots.values()}) == 2 and
            len({r['output'] for r in (baseline, *boots.values())}) == 3, 'reused disk snapshot or process')
    for name in prior.FILES:
        count = 1 if name == 'checkpoint.conf' else 3
        require(len({r['logs'][name] for r in (baseline, *boots.values())}) == count, 'reused capture: '+name)
    for case in CASES:
        r = boots[case]
        request = case == 'request'
        require(set(r) == set(baseline) | HANDOFF and
                encoded({k: r[k] for k in unchanged}) == encoded(unchanged) and
                encoded({k: r[k] for k in HANDOFF}) == encoded({
                    'event_sequence': [v[2] for v in POINTS], 'valid_word_readback': True, 'raw_duplicates': 0,
                    'hvc_instruction_callback': True, 'finish_return_w0': 1, 'command_readback': 0}),
                'storage, supervisor, publication or return differed: '+case)
        require(type(r['qemu_pid']) is int and r['qemu_pid'] > 0 and r['cpu_rows'] == 1+baseline['cpu_rows'] and
                r['psci_calls'] == 5+request and r['psci_reset_requested'] is request and
                len(r['entry_sp_mod16']) == 3 and set(r['entry_sp_mod16']) <= {0, 8} and
                r['execution'] == {'qemu_pid': r['qemu_pid'], 'qemu_exit': EXIT[case], 'host_signal': None, 'sent': 6} and
                set(r['logs']) == set(prior.FILES) and r['output'] != r['input'], 'wrong exit mode or guest')


def reconstruct(ledger, *, rebuild):
    record = saved_inputs(ledger, rebuild=rebuild)
    binary = private_bytes(ledger/PLUGIN) if rebuild else None
    shared = None
    boots = {}
    for case in CASES:
        rec, boots[case] = arm(ledger/case, case, binary)
        require(shared is None or encoded(shared) == encoded(rec), 'different challenge or guest')
        shared = rec
    compare(boots)
    snaps = [store.read_snapshot(ledger/k/'snapshot.zlib') for k in CASES]
    comparison = last.differences(*snaps)
    require(all(prior.apfs.hash_bytes(snap) == boots[case]['output'] and
                prior.original.reset.detach.files(ledger/case, prior.FILES) == boots[case]['logs']
                for case, snap in zip(CASES, snaps, strict=True)) and
            record == saved_inputs(ledger, rebuild=False), 'changed capture')
    report = {'rehearsal_sha256': sha(ledger/'rehearsal.json'), 'guest_efi': shared['efi'],
              'manifest': layout.MANIFEST, 'original_sites': prior.SITES, 'extra_return_pc': hex(io.RETURN),
              'argv_sha256': io.COMMANDS, 'observer_sha256': io.BINARY, 'boots': boots, 'comparison': comparison}
    raw = encoded(report)+b'\n'
    token = shared['serial_tx'][1].removeprefix('put ')
    require(not any(s in raw for s in (token.encode(), b'put ', b'serial_tx', b'random-seed', b'/Users/',
                                       b'/nix/', b'/Volumes/')), 'sensitive input in report')
    return raw


def qualify(ledger, *, replay):
    """No guest launch. Issue once and only after reconstructing and checking both inputs and outputs."""
    old.reserve()
    require(type(replay) is bool, 'unknown verification mode')
    os.umask(0o077)
    expected = {*CASES, PLUGIN, 'rehearsal.json'} | ({'verified.json'} if replay else set())
    require({p.name for p in ledger.iterdir()} == expected, 'partial or previously qualified capture')
    raw = reconstruct(ledger, rebuild=True)
    require({p.name for p in ledger.iterdir()} == expected, 'ledger changed')
    old.reserve()
    target = ledger/'verified.json'
    if not replay:
        io.store(target, raw)
    require(private_bytes(target) == raw, 'changed handoff observations')
    return raw
