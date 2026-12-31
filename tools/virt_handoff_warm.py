"""Read the original four-boot ticket trace, not the later -no-reboot preflight pair.

Follow each observed handoff across both sides of the reset in one QEMU process.
No command execution, guest launch, EFI staging, media input or new qualification.
"""
import contextlib
import itertools
import json
import os
import sys
from pathlib import Path

import apfs
import virt_detach_trace as trace
import virt_ticket as ticket
import virt_ticket_catalog as catalog
from r0 import require, sha
from sources import ROOT
from virt_detach_io import BASE, WORK
from virt_reset_trace import ARM, CTRL
from virt_ticket import block, commit, data, power, rng, store

LEDGER = WORK/'ledger-0jrqy6cj'
SOURCE = ROOT/'evidence/darwin-ticket-tcg.json'
PIN = catalog.PINS['darwin-ticket-tcg']
FW_BUS = '927fdc55681ca6b1c243311fa018b93d31192df79ff9693676e8d8894c352703'
FW_PCI = '63799dec523ee9c496876704b702591c143b5fa0d75d84a03b7de2ac5d274259'
CASES = power.ROLL
READ, WRITE, FLUSH = '_sp11_nvme_read', '_sp11_nvme_write', '_sp11_nvme_flush'
PARSE, INIT = '_sp11_nvme_parse_gpt', '_sp11_nvme_init'
DRIVER = (FLUSH, WRITE, READ, PARSE)
FINAL = ['_PEHaltRestart', '_PEHaltRestartInternal', '_cycle_action', '_sp11_power_dispatch', '_cycle_invoke',
         ticket.FINISH, ticket.EVENT, '_cycle_hvc']
FINAL_LR = (0x4b98084, 0x4b98084, 0x515b0ec, 0x515b0ec, 0x515b0ec, 0x4eeb5ec, 0x52571d4, 0x4eeb5fc)
FIRST_WRITE = (300, 327, 331, 330)


def original():
    require(os.geteuid() != 0 and sha(SOURCE) == PIN and all(d.is_dir() and d.resolve() == d and
            d.stat().st_uid == os.geteuid() and d.stat().st_mode & 0o777 == 0o700 for d in (WORK, LEDGER)),
            'fixed private ticket archive required')
    meta = json.loads(SOURCE.read_bytes())
    result = meta['results']
    require(ROOT/meta['ledger'] == LEDGER and meta['order'] == list(CASES) and meta['device'] == ticket.DEVICE and
            meta['probes'] == ticket.PROBES and meta['driver'] == ticket.DRIVER and meta['generated'] == ticket.GENERATED
            and all(sha(ROOT/'probe'/k) == v for k, v in ticket.PROBES.items()), 'wrong ticket archive')
    for name, pin in (result['logs'] | {'verified.json': meta['verified_sha256']}).items():
        p = LEDGER/name
        st = p.lstat()
        require(p.resolve() == p and p.is_file() and st.st_uid == os.geteuid() and st.st_nlink == 1 and
                st.st_mode & 0o777 == 0o600 and sha(p) == pin, 'different original archive: '+name)
    require(json.loads((LEDGER/'verified.json').read_bytes()) == result and result['qemu_pid'] == 59740,
            'wrong verified process')
    ticket.compare(result)
    return result


def firmware(log, early, generation):
    """No inferred receiver from a RESET or a formatted RAM page alone."""
    tags = ['UEFI firmware (version edk2-', 'UNIXNU: UniXNU 0.1.0 starting', 'UNIXNU: xnu: handing off',
            f'TCG-TICKET: generation {generation}\n', 'TCG-RNG: in-memory seed 256\n', 'DARWINBOOT: command line: ',
            ticket.RESUME if generation else ticket.CREATE, 'inputs validated; exiting boot services',
            'Darwin Kernel Version 25.5.0:', 'supervisor ready;', 'numMountedAPFSVolumes 0',
            'MACH Reboot' if generation < 3 else 'CPU halted']
    require(log.count('tcgcommit=') == log.count('TCG-TICKET:') == 1 and log.count('data-reset=') == int(not generation)
            and all(log.count(k) == 1 for k in tags) and [log.index(k) for k in tags] == sorted(log.index(k) for k in tags),
            'missing or wrong firmware-to-user sequence')
    pci = [line for line in early.splitlines() if 'pci_cfg_write' in line]
    bus = [line for line in early.splitlines() if 'pci_nvme_' in line]
    require(apfs.hash_bytes('\n'.join(pci).encode()) == FW_PCI and apfs.hash_bytes('\n'.join(bus).encode()) == FW_BUS
            and len(pci) == 272 and sum(x.startswith('pci_nvme_read ') for x in bus) == 136 and
            [x for x in pci if x.startswith(ARM)][-2:] == [ARM+'0x2', ARM+'0x0'] and
            early.rindex('pci_nvme_') < early.rindex(ARM+'0x2') < early.rindex(ARM+'0x0') < early.rindex('virtio_rng_pushed')
            and power.PSCI.findall(early) == [('0000000080000000', '0'*16), ('0000000084000050', '0'*16)],
            'not a full firmware probe and EFI read interval')


def final(rows, parts, generation):
    reset = int(generation < 3)
    fid = power.RESET if reset else power.OFF
    tail = rows[-8:]
    require([r.key for r in tail] == FINAL and all(r.psr & 0x3df == 0x204 for r in tail) and
            tuple(r.regs[30]-BASE for r in tail) == FINAL_LR, 'different final dispatch or caller')
    pe, internal, action, dispatch, invoke, finish, event, hvc = tail
    require(pe.frame == internal.frame != action.frame == dispatch.frame == invoke.frame and finish.frame == hvc.frame
            and pe.regs[0] == internal.regs[0] == action.regs[0] == finish.regs[0] == reset and internal.regs[1] == 0 and
            dispatch.regs[:3] == (reset, 1, 1) and invoke.regs[0] == fid and hvc.regs[:2] == (fid, 0) and
            event.regs[:4] == (3, generation, reset, (generation+1)*reset), 'wrong publication or power call')
    calls = [(i, m) for i, p in enumerate(parts) for m in power.PSCI.findall(p)]
    ending = parts[-1].splitlines()
    require([i for i, _ in calls] == [i for i, r in enumerate(rows) if r.key == '_cycle_hvc'] and len(calls) == 4 and
            all(rows[i].regs[:2] == (int(x0, 16), int(x1, 16)) for i, (x0, x1) in calls) and
            calls[-1] == (len(rows)-1, (f'{fid:016x}', '0'*16)) and parts[-3].count(ARM+'0x0\n') == 1 and
            len(ending) >= 2 and power.PSCI.fullmatch(ending[-1 if reset else -2]) and
            (reset or ending[-1] == 'qemu_system_shutdown_request reason=6'), 'unpaired HVC, PCI close or PSCI')
    return {'power': 'RESET' if reset else 'OFF', 'published_generation': generation+1 if reset else None,
            'finish_entry_row': len(rows)-2, 'event_row': len(rows)-1, 'terminal_hvc_row': len(rows)}


def driver(rows, parts, ops, generation):
    """The original trace has entries and requests, NOT per-CID completions or return PCs."""
    at = [i for i, r in enumerate(rows) if r.key in DRIVER]
    require(len(at) == len(ops) and len(parts) == len(rows), 'wrong number of calls')
    names = [r.key for r in rows]
    begin, consume, fence, stop, out = (names.index(k) for k in (commit.BEGIN, ticket.IN, commit.FENCE,
                                                                 commit.STOP, ticket.OUT))
    require(all(names.count(k) == 1 for k in (INIT, commit.BEGIN, ticket.IN, commit.FENCE, commit.STOP, ticket.OUT,
            ticket.FINISH, '_mount', 'init_start', '_unmount')) and names.count(ticket.EVENT) == 3 and
            names[consume:consume+5] == [ticket.IN, ticket.EVENT, commit.FENCE, commit.EVENT, '_cycle_observe'] and
            names[out:out+6] == [ticket.OUT, ticket.EVENT, commit.EVENT, '_cycle_observe', commit.EVENT, '_cycle_observe'],
            'missing receipt boundary')
    phase = 2 if generation else 1
    ctrl = rows[fence].regs[0]
    require(ctrl and rows[consume].frame == rows[consume+1].frame == rows[fence].frame and
            [r.regs[30]-BASE for r in rows[consume:consume+3]] == [0x5257f50, 0x5257f70, 0x5257f84] and
            rows[consume+1].regs[:4] == (1, generation, phase, 292) and rows[fence].regs[1:4] == (7, 0, 1) and
            rows[fence+1].regs[:4] == (1, phase, 0, 292) and rows[out+4].regs[3] == 1 and
            all(r.psr & 0x3df == 0x204 for r in rows[consume:consume+4]+rows[out:out+6]), 'unconfirmed fence or STOP')
    require(begin+1 == names.index(INIT) == at[0]-1 and at[291]+1 == consume and
            fence < at[292] < names.index('_mount') < names.index('init_start') < names.index('_unmount') < stop and
            at[-260] == stop+1 and at[-1] == out-1 and out+5 < names.index('_reboot'), 'wrong I/O position')
    config = [(i, line) for i, part in enumerate(parts) for line in part.splitlines() if 'pci_cfg_write' in line]
    require(config == [(begin, CTRL+'0x407'), (consume-1, ARM+'0x2'), (out+3, CTRL+'0x403'), (len(rows)-3, ARM+'0x0')]
            and parts[consume-1].index('pci_nvme_read cid 296 ') < parts[consume-1].index(ARM+'0x2'),
            'unexpected PCI configuration or early ticket consumption')
    expected = list(data.bus_lines(ops))
    require([x for part in parts for x in part.splitlines() if 'pci_nvme_' in x] == expected and
            rows[begin+1].regs[0] == ctrl and trace.traffic(parts[begin+1]) == expected[:4], 'unexpected bus traffic')
    # Match even repeated requests to the particular wrapper and its caller using the CID.
    for j, (idx, (op, lba, count)) in enumerate(zip(at, ops, strict=True)):
        entry = rows[idx]
        cid = j+5
        if cid == 7:
            key, lr = PARSE, 0x5257a48
            require((op, lba, count) == (2, 1, 1) and rows[at[j+1]].regs[1:3] == (2, 1), 'wrong inline header')
        else:
            key = DRIVER[op]
            if op == 2:
                if (lba, count) in ((0, 34), (commit.SECTORS-33, 33)):
                    lr = 0x52581a4 if lba else 0x525811c
                elif j < 35:
                    lr = 0x5256a94
                elif j < 292:
                    lr = 0x5257b44
                else:
                    lr = 0x5258a9c if idx > stop else 0x52583ac
            elif op == 1:
                lr = 0x52586e8
            else:
                lr = 0x5258c54 if idx > stop else 0x525884c
            require(not op or entry.regs[1:3] == (lba, count), 'wrong transfer arguments')
        require(entry.key == key and entry.regs[30] == BASE+lr and entry.psr & 0x3df == 0x204 and
                entry.regs[0] == ctrl and trace.traffic(parts[idx]) == expected[4+j*2:6+j*2],
                f'unmatched driver entry or command at CID {cid}')
    first = next(n for n, (op, _, _) in enumerate(ops) if op == 1)
    require(first+5 == FIRST_WRITE[generation] and fence < at[first] < stop and
            (not generation or names.index('_unmount') < at[first]), 'early or different write')
    return {'ticket_in_row': consume+1, 'fence_entry_row': fence+1, 'fence_success_receipt_row': fence+2,
            'first_write_row': at[first]+1, 'first_write_cid': first+5, 'initial_reads': 292, 'final_reads': 259,
            'first_write_lba': ops[first][1], 'first_write_sectors': ops[first][2], 'unmount_row': names.index('_unmount')+1,
            'stop_receipt_row': out+5, 'first_pid1_row': names.index('init_start')+1, 'submitted_io': len(ops),
            'last_cid': len(ops)+4, 'inline_gpt_cid': 7, 'submitted_writes': sum(k == 1 for k, _, _ in ops)}


def inspect(case, log, cpu, inputs):
    generation = CASES.index(case)
    _, s, pcs = inputs
    rows = trace.rows(cpu, s, pcs)
    early, *parts = cpu.split(' PC=')
    firmware(log, early, generation)
    head, body = cpu.split(f' PC={s[commit.BEGIN]:016x} ')
    body, late = body.rsplit(f' PC={s[commit.EVENT]:016x} ', 1)
    ops = commit.prefix_ops()+commit.bus('reopen' if generation else 'create', head, body, late, ticket=True)
    power.check_psci(cpu, generation < 3)
    return {'generation': generation, 'cpu_rows': len(rows), 'firmware_reads': 136, 'firmware_pci_writes': 272,
            **driver(rows, parts, ops, generation), **final(rows, parts, generation)}


def transitions(sequence, results):
    """No continuing an incomplete prefix or treating the final OFF as a fourth handoff."""
    require([r['case'] for r in sequence] == list(CASES) and [r['generation'] for r in sequence] == list(range(4)),
            'missing, repeated or reordered boot')
    links = []
    for sender, receiver in itertools.pairwise(sequence):
        i = receiver['generation']
        a, b = (results['boots'][r['case']] for r in (sender, receiver))
        require(sender['power'] == 'RESET' and sender['published_generation'] == i and
                sender['stop_receipt_row'] < sender['finish_entry_row'] < sender['event_row'] < sender['terminal_hvc_row']
                == sender['cpu_rows'] and a['controller_stopped'] is True and a['power']['psci'] == hex(power.RESET) and
                a['events'][-1] == [3, i-1, 1, i] and a['next'] == b['claim'] and a['output'] == b['input'] and
                b['events'][0] == [1, i, 2, 292] and receiver['initial_reads'] == 292 and receiver['firmware_reads'] == 136
                and receiver['ticket_in_row'] < receiver['fence_entry_row'] < receiver['fence_success_receipt_row'] <
                receiver['first_pid1_row'] < receiver['unmount_row'] < receiver['first_write_row'] < receiver['stop_receipt_row']
                and receiver['first_write_cid'] == FIRST_WRITE[i] and receiver['submitted_writes'] == b['writes'] > 0,
                'no complete handoff to generation '+str(i))
        links.append([sender['generation'], i])
    require(sequence[-1]['power'] == 'OFF' and sequence[-1]['published_generation'] is None and
            results['boots']['empty']['events'][-1] == [3, 3, 0, 0] and results['boots']['empty']['power']['psci'] ==
            hex(power.OFF), 'wrong terminal boot')
    return links


def evidence():
    results = original()
    rec = json.loads((LEDGER/'run.json').read_bytes())
    token = rec['serial_tx'][1].removeprefix('put ')
    tx = [cmd for k in CASES for cmd in (*store.requests(k, token), power.command(k, rolling=True))]
    require(rec['serial_tx'] == tx and rec['qemu_pid'] == results['qemu_pid'] and rec['qemu_exit'] == 0 and
            '-no-reboot' not in rec['argv'] and rec['argv'].count(ticket.DEVICE) == 1 and
            rec['efi'] == results['efi'] == rng.hashes(LEDGER, ticket=True), 'not the original warm run')
    raw = (LEDGER/'cpu.log').read_text()
    serial = (LEDGER/'serial.log').read_bytes().decode('ascii', 'replace').replace('\r', '')
    require(block.unique_entries(raw) == raw, 'unexpected duplicate checkpoint')
    boots = power.split_reset(serial, raw, rolling=True)
    before, marker = commit.fresh(), None
    sequence = []
    for i, (case, (log, cpu)) in enumerate(zip(CASES, boots, strict=True)):
        inputs = ticket.arguments(rec['inputs'], case, before)
        report, s, pcs = inputs
        after = store.read_snapshot(LEDGER/(case+'.zlib'))
        row = inspect(case, log, cpu, inputs)
        with contextlib.redirect_stdout(sys.stderr):
            boot, marker = store.verify_boot(case, log, cpu, WORK, before, after, inputs, token, marker,
                                             cycle=True, rolling=True, ticket=True)
        store.user_io(cpu, s, pcs, case, 176)
        boot.update(ticket.transfer(cpu, s, before, after, i, terminal=True))
        boot['rng'] = rng.check_boot(log, cpu, report, s, ticket=True)
        require(boot == results['boots'][case] and marker == {165} and store.file_page(token, after) == 176 and
                (not i or results['boots'][CASES[i-1]]['next'] == boot['claim']), 'wrong media or claim transition')
        sequence.append(row | {'case': case})
        before = after
    require(original() == results, 'archive mutated')
    doc = {'scope': 'Original ticket positive control only. One existing TCG trace; not the preflight pair or a cut.',
           'source_sha256': PIN, 'verified_sha256': json.loads(SOURCE.read_bytes())['verified_sha256'],
           'observer_sha256': sha(Path(__file__)), 'logs': results['logs'], 'qemu_pid': results['qemu_pid'],
           'row_numbers': 'One-based CPU snapshots within each boot; not timestamps or serial clock alignment.',
           'boots': sequence, 'firmware_pci_sha256': FW_PCI, 'firmware_nvme_sha256': FW_BUS,
           'reset_to_next_firmware_and_media': transitions(sequence, results), 'next_boot_after_off': False,
           'finish_success_evidence': 'Publication event followed by the original caller reaching HVC; no direct W0 sample.',
           'per_cid_completions_traced': False, 'per_cid_returns_traced': False, 'reset_cut_injected': False,
           'writable_cold_resume': False, 'physical_power_loss': False, 'hardware_execution': False,
           'usb_staged': False, 'install_ready': False, 'erase_authorized': False}
    text = json.dumps(doc, sort_keys=True, indent=2)+'\n'
    require(not any(v in text for v in (token, token.encode().hex(), '/Users/', 'put ', 'serial_tx')), 'private input')
    return text


if __name__ == '__main__':
    require(len(sys.argv) == 1, 'no arguments')
    sys.stdout.write(evidence())
