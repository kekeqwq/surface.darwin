"""Loss of TCG test RAM after clean APFS detach, before the guest reset path.

The first VM is host-stopped, not powered off. No new claim is issued. The
second receives the identical cold FAT and the same temporary medium, but a
fresh volatile device. No input disk, saved snapshot or argv is ever executed.
"""
import json
import os
import tempfile
import zlib
from pathlib import Path

import virt_ticket as t
import virt_ticket_cut as abrupt
from r0 import require, sha
from sources import ROOT
from virt_ticket import block, c2, commit, data, guest, power, rng, store

REFERENCE = ROOT/'build/darwin-ticket-ueq285x5'
SAMPLE = ROOT/'evidence/darwin-ticket-tcg.json'
CASES = ('create', 'bad-claim')


def recipe(d, case, token, *, cut):
    require(case in CASES and sha(SAMPLE) == '9960d03ae8617b87f794e65b4bc9cf19266aacd8af482e9dca4c127ac8e5d75d',
            'expected archived warm run')
    rec = t.recipe(REFERENCE, d)
    require(rec['efi'] == json.loads(SAMPLE.read_text())['results']['efi'] and '-no-reboot' not in rec['argv'],
            'wrong disposable fixture')
    rec['argv'].append('-no-reboot')
    rec['serial_tx'] = store.requests(case, token)
    if cut and case == 'create':
        rec['serial_tx'] = rec['serial_tx'][:2]
        rec['qemu_exit'] = -9
    return rec


def capture(ledger, *, cut):
    token = os.urandom(8).hex()
    before = commit.fresh()
    with c2.DataMedium(before) as medium:
        for case in CASES:
            d = ledger/case
            d.mkdir(mode=0o700)
            rec = recipe(d, case, token, cut=cut)
            require(all(token.encode() not in (d/'synthetic'/p).read_bytes() for p in rec['efi']) and
                    token.encode() not in commit.inputs(REFERENCE), 'token supplied to guest outside serial')
            cmd = store.bind_medium(rec['argv'], medium, before)
            if cut and case == 'create':
                pid = abrupt.interrupt(d, cmd, rec['serial_tx'])
            else:
                pid = guest.exchange(d, cmd, iter(rec['serial_tx']), readback=True)
            with (d/'run.json').open('x') as fp:
                fp.write(json.dumps(rec | {'qemu_pid': pid}, indent=2)+'\n')
            after = medium.snapshot()
            with (d/'snapshot.zlib').open('xb') as fp:
                fp.write(zlib.compress(after, 1))
            # Verify the precise interruption point or normal detach before
            # the cold reader runs. Never reissue a declaration here.
            inspect(d, case, token, before, after, rec, cut=cut)
            require(medium.snapshot() == after, 'unexpected change after process exit')
            before = after


def inspect(d, case, token, before, after, rec, *, cut):
    require(rng.hashes(d, ticket=True) == rec['efi'], 'changed EFI')
    log = (d/'serial.log').read_bytes().decode('ascii', 'replace').replace('\r', '')
    cpu = block.unique_entries((d/'cpu.log').read_text())
    report, s, pcs = rec['inputs']
    create = case == 'create'
    require(log.count('UEFI firmware (version ') == log.count('TCG-TICKET:') == 1 and
            'TCG-TICKET: generation 0\nTCG-RNG: in-memory seed 256\n' in log and
            t.CREATE in report['args'] and report['store_claim'] == t.window(commit.fresh()).hex() and
            'power: normal' not in log and not any(data.records(cpu, s, k) for k in
            (t.FINISH, '_cycle_invoke', '_cycle_action', '_reboot')) and 'virtio_blk_handle_write' not in cpu,
            'not a cold launch or a premature reset')
    calls = [int(m[1], 16) for m in power.PSCI.finditer(cpu)]
    require(calls == [0x80000000, 0x84000050]+[0x84000000, 0x8400000a, 0x8400000a]*create and
            cpu.count('arm_psci_call') == len(calls), 'unexpected firmware or power action')
    receipt = rng.check_boot(log, cpu, report, s, ticket=True)
    if cut and create:
        return abrupt.inspect(log, cpu, rec, token, REFERENCE, before, after) | {'rng': receipt}
    result, marker = store.verify_boot(case, log, cpu, REFERENCE, before, after, rec['inputs'], token, None,
                                       cycle=False, ticket=create, cold_loss=not create, before_reset=create)
    page = store.file_page(token, after)
    store.user_io(cpu, s, pcs, case, page)
    if create:
        require(marker == {165} and page == 176, 'wrong user or marker location')
        t.transfer(cpu, s, before, after, 0, terminal=False)
    else:
        require(before == after and t.window(before) != bytes.fromhex(report['store_claim']) and
                all(not data.records(cpu, s, k) for k in (t.EVENT, t.IN, t.OUT, commit.FENCE)) and page == 176,
                'stale initial declaration was accepted')
    return result | {'rng': receipt, 'ticket_events': [list(r) for r in data.records(cpu, s, t.EVENT)],
                     'store_events': [list(r) for r in data.records(cpu, s, commit.EVENT)], 'page': page}


def verify(ledger, *, replay, cut=False):
    t.private(REFERENCE, ledger)
    require(type(cut) is bool and ledger.name.startswith('ledger-cut-' if cut else 'ledger-loss-'), 'not a loss fixture')
    before, arms = commit.fresh(), {}
    if not replay:
        capture(ledger, cut=cut)
    for case in CASES:
        d = ledger/case
        paths = ('run.json', 'cpu.log', 'serial.log', 'snapshot.zlib')
        require(d == d.resolve() and all((d/k).is_file() and not (d/k).is_symlink() and
                (d/k).stat().st_nlink == 1 for k in paths), 'not independent case files')
        saved = json.loads((d/'run.json').read_text())
        pid = saved.pop('qemu_pid')
        if case == 'create':
            token = saved['serial_tx'][1].removeprefix('put ')
        with tempfile.TemporaryDirectory(dir=REFERENCE) as tmp:
            rec = recipe(Path(tmp), case, token, cut=cut)
        require(type(pid) is int and pid > 0 and saved == rec and
                all(token.encode() not in (d/'synthetic'/p).read_bytes() for p in rec['efi']) and
                token.encode() not in commit.inputs(REFERENCE), 'wrong boot recipe or challenge source')
        after = store.read_snapshot(d/'snapshot.zlib')
        result = inspect(d, case, token, before, after, rec, cut=cut)
        arms[case] = result | {'qemu_pid': pid, 'logs': {k: sha(d/k) for k in paths}}
        before = after
    require(arms['create']['qemu_pid'] != arms['bad-claim']['qemu_pid'], 'not independent cold boots')
    content = json.dumps({'boots': arms, 'efi': rec['efi']}, sort_keys=True, indent=2)+'\n'
    path = ledger/'verified.json'
    if replay:
        require(not path.is_symlink() and path.read_text() == content, 'cold refusal evidence drift')
    else:
        with path.open('x') as fp:
            fp.write(content)
    print('verified:', sha(path))


def run(replay, *, cut=False):
    prefix = 'ledger-cut-' if cut else 'ledger-loss-'
    d = replay.resolve(strict=True) if replay else Path(tempfile.mkdtemp(prefix=prefix, dir=REFERENCE))
    print('ledger:', d, flush=True)
    verify(d, replay=bool(replay), cut=cut)
