"""Replay five filtered captures. Never feed a guest a host disk or publish its token."""
import argparse
import contextlib
import io
import json
import os
import re
import struct
import tempfile
from pathlib import Path

import virt_detach_mount as mount
import virt_handoff_chain_bus as bus
import virt_retained_io as cap
from r0 import require, sha
from sources import ROOT
from virt_handoff_chain_verify import CHECKS
from virt_retained_io import (
    ARMS,
    PAGE,
    WORK,
    build,
    ctrl,
    digest,
    hash_bytes,
    inputs,
    ro,
    ticket,
)

LEDGER = WORK/'ledger-retained-bsxmbd0r'
CAPTURE = '52c22a33b8865ebf8a7540505759bda82539db045a62fe69215f32fd44ba6831'
FIRMWARE = '039668e8019ca5476c16ba27ada41f1320267fde8ad76bdf2ba04229e53b32af'
OUTPUT = ROOT/'evidence/darwin-handoff-retained-tcg.json'
COMMIT = ctrl.commit


def firmware(cpu, log, busy):
    head, *parts = cpu.split(' PC=')
    pci = bus.pci(head)
    require(hash_bytes('\n'.join(pci).encode()) == FIRMWARE and head.count('pci_cfg_write') == 280 and
            head.count('pci_nvme_read ') == 136 and cpu.count('arm_psci_call') == 2 and
            [(int(a, 16), int(b, 16)) for a, b in ticket.power.PSCI.findall(head)] == CHECKS[:2] and
            not any(k in cpu for k in ('virtio_blk_handle_write', 'qemu_system_', 'pci_nvme_write',
                                       'pci_nvme_flush', 'pci_nvme_err_')), 'different PCI or PSCI sequence')
    ram = ctrl.audit.flush.RAM
    require([x[len(ram):] for x in pci if x.startswith(ram)][-10:] == ['0x2', '0x0']*5 and
            log.count('UEFI firmware (version ') == 1 and 'panic(cpu' not in log and 'I/O error' not in log,
            'not a single clean boot with BAR command restored')
    outcome = 'Compromised Data' if busy else 'Success'
    stamp = '44574D32' if busy else '44574D31'
    expected = [f'TCG-RETAINED: restored {stamp} generation 1', f'TCG-RETAINED: unchanged, reader {outcome}']
    if not busy:
        expected.append('TCG-RNG: in-memory seed 256')
    require([s for s in log.splitlines() if s.startswith(('TCG-RETAINED:', 'TCG-RNG:'))] == expected and
            bool(parts) != busy, 'not the expected firmware decision or seed')
    entropy = ctrl.rng.transfers(cpu, filled=not busy)
    if busy:
        require('DARWINBOOT: boot refused: Compromised Data; firmware retained' in log and
                log.count('UNIXNU: menu: shown') == 2 and "default 0 'c2', timeout -1 ms" in log and
                ro.guest.trace.PROMPT not in log, 'BUSY did not return to the manual menu')
    return {'firmware_reads': 136, 'firmware_pci_sha256': FIRMWARE, 'rng_requests': entropy, 'reader': outcome,
            'kernel_records': len(parts), 'bar_unchanged': True, 'final_bar_command': 0}


def plan(match):
    prefix = COMMIT.prefix_ops()
    reads = [(2, COMMIT.FIRST+p*8, count*8) for p, count in mount.RANGES['clean']]
    return prefix+prefix[:2]+reads+prefix[:2] if match else prefix


def controller(cpu, rows, page, match):
    parts = cpu.split(' PC=')[1:]
    keys = [r.key for r in rows]
    start = keys.index(COMMIT.BEGIN)
    require(len(parts) == len(rows) and keys[start:start+3] == [COMMIT.BEGIN, build.CLAIM, '_sp11_nvme_init'] and
            all(keys.count(k) == 1 for k in (COMMIT.BEGIN, build.CLAIM, '_sp11_nvme_init', COMMIT.STOP)) and
            struct.pack('<4Q', *rows[start+1].regs[:4]) == page[8:40] and
            rows[start+1].psr & 0x3df == 0x204, 'missing or different claim at the kernel consumer')
    ops = plan(match)
    groups = bus.transactions(ops)
    calls = [i for i, k in enumerate(keys) if k in (*bus.DRIVERS, bus.PARSE)]
    events = [i for i, k in enumerate(keys) if k == COMMIT.EVENT]
    states = [rows[i].regs[:4] for i in events]
    require(len(calls) == len(ops) == (304 if match else 292) and calls[0] == start+3 and
            states == [(1, 2, 0 if match else 15, 292), (2, 6 if match else 0, 0, 0), (3, 0, 0, 1)] and
            calls[291] < events[0] < keys.index(COMMIT.STOP) < events[1] < events[2] and
            (not match or events[0] < calls[292] < calls[-1] < keys.index('_mount')),
            'unexpected decision, read or controller shutdown')
    expected = {start+1: [ctrl.audit.flush.NVME+'0x407'],
                start+2: [ctrl.trace.OFF.rstrip(), ctrl.trace.ON.rstrip()]+[line for group in groups[:4] for line in group],
                events[1]: [ctrl.trace.OFF.rstrip(), ctrl.audit.flush.NVME+'0x403']}
    for i, pos in enumerate(calls):
        code, lba, count = ops[i]
        require(code == 2 and keys[pos] == (bus.PARSE if i == 2 else '_sp11_nvme_read') and
                (i == 2 or rows[pos].regs[1:3] == (lba, count)), 'different driver request')
        expected[pos] = groups[i+4]
    for i, part in enumerate(parts):
        require(bus.pci(part) == expected.get(i, []), 'unexpected or misplaced PCI traffic at '+str(i))
    return {'reads': len(ops), 'completed_including_admin': len(groups), 'store_events': states,
            'controller_stopped': True, 'bus_master_disabled': True, 'claim_matches_bar': True}


def mounted(d, cpu, rec, snap, token):
    # Only after the exact raw per-packet audit. The older VFS verifier expects submissions
    # without the extra callbacks, completions and controller transitions in this trace.
    extra = ('pci_nvme_mmio_', 'pci_nvme_enqueue_req_completion', 'pci_nvme_rw_cb')
    with tempfile.TemporaryDirectory(dir=WORK) as tmp:
        path = Path(tmp)
        (path/'serial.log').write_bytes((d/'serial.log').read_bytes())
        (path/'cpu.log').write_text(''.join(x for x in cpu.splitlines(True) if not x.startswith(extra)))
        with contextlib.redirect_stdout(io.StringIO()):
            result = mount.inspect(path, 'clean', rec, snap, token)
    require(result['reads'] == 304 and result['bytes_verified'] == 4096 and result['ticks'] >= 5 and
            result['reads_before_controller'] == 136 and result['eof'] and result['saved'], 'incomplete cold lookup')
    return {k: result[k] for k in ('selected_xid', 'read_only', 'bytes_verified', 'eof', 'ram_read',
                                    'unmount_flags', 'ticks', 'preload', 'overlay_pages')}


def rejected(cpu, log, rec, rows):
    report, s, _pcs = rec['inputs']
    with contextlib.redirect_stdout(io.StringIO()):
        ro.guest.trace.verify_startup(log, cpu, report, s, ro.guest.INIT, False)
    denied = ('_mount', '_unmount', '_native_ufs_store_read', '_sp11_nvme_write', '_sp11_nvme_flush',
              '_native_ufs_store_sync', '_panic', '_panic_with_options', '_cs_invalid_page')
    names = [r.key for r in rows]
    require(not set(denied).intersection(names) and '_execve' in names and '_wait4' in names and
            [r.regs[:4] for r in rows if r.key == mount.apfs.EVENT] ==
            [(1, 0, 0, 0), (2, 144, 144, 1), (3, ctrl.c2.MD_SIZE, COMMIT.SIZE, 1), (4, 1, 1, 1), (10, 1, 1, 0)]
            and 'disk1 checkpoint search' not in log and 'mount-complete volume TCGData' not in log, 'unexpected mount')
    head, df, job, ticks, end = log.split(ro.guest.trace.PROMPT)
    timer = re.fullmatch(r'ticks\ncompleted sleeps: ([1-9][0-9]*)\n', ticks)
    require(head.endswith(ro.guest.trace.READY+'\n') and df ==
            'df\n/  hfs  root_device  ro\n/System/Volumes/Data  hfs  root_device  ro\n' and
            job == 'job\nchild exited 23; boot ID verified\n' and timer and not end, 'liveness after refusal')
    return {'ticks': int(timer[1]), 'data_path': 'root_device', 'child_exit': 23}


def verify(rebuild=False):
    require(LEDGER.resolve() == LEDGER and sha(LEDGER/'capture.json') == CAPTURE, 'different retained capture')
    record = json.loads(ctrl.pre.private_bytes(LEDGER/'capture.json'))
    captures = record.pop('captures')
    require(record == cap.baseline() and set(captures) == set(ARMS) and
            len({v['pid'] for v in captures.values()}) == len(ARMS), 'changed inputs or recycled process')
    previous, samples = inputs.archives()
    require(previous == build.parent()['inputs'], 'other sender archives')
    pages = {k: sample[0] for k, sample in samples.items()}
    results, parents = {}, set()
    for k in ARMS:
        d = LEDGER/k
        pinned = captures[k]
        require(d.resolve() == d and ro.writer.files(d, ro.FILES) == pinned['logs'], 'changed capture')
        rec = json.loads(ctrl.pre.private_bytes(d/'run.json'))
        disk, origin, page = cap.fixture(k, pages)
        info, snap, token = inputs.cold.capture.source(disk)
        pid, parent, out = (rec.pop(key) for key in ('qemu_pid', 'parent_pid', 'output'))
        parents.add(parent)
        require(pid == pinned['pid'] and pid > 0 and parent > 0 and digest(rec) == pinned['recipe'] and
                rec['input'] == out == info['medium_sha256'] == hash_bytes(snap) and rec['arm'] == k and
                digest(rec['argv']) == cap.COMMAND and digest(rec['inputs']) == cap.INPUTS and
                rec['serial_tx'] == cap.TX[k] and rec['efi'][PAGE] == hash_bytes(page) and token not in str(rec)
                and rec['argv'].count(ro.SLOT) == rec['argv'].count('-no-reboot') == 1 and
                'readonly=on' in ro.SLOT, 'wrong recipe, fixture or medium')
        if rebuild:
            require(cap.stage(k, pages) == (digest(rec), cap.COMMAND, cap.INPUTS, rec['efi'][cap.rng.ADT]),
                    'different reconstructed EFI inputs')
        busy, match = k == 'busy', k in inputs.CASES
        trace = d/'cpu.log'
        require(trace.resolve() == trace and trace.is_file() and trace.stat().st_nlink == 1 and
                trace.stat().st_uid == os.getuid() and trace.stat().st_mode & 0o777 == 0o600 and
                0 < trace.stat().st_size < 2 << 20, 'unexpected CPU trace')
        cpu = trace.read_text(encoding='ascii')
        log = ctrl.pre.private_bytes(d/'serial.log').decode('ascii', 'replace').replace('\r', '')
        require(token not in log and token not in cpu and mount.block.unique_entries(cpu) == cpu, 'leak or duplicate')
        row = firmware(cpu, log, busy)
        if busy:
            row.update(reads=0, claim_matches_bar=None, controller_stopped=None)
        else:
            rows = ctrl.trace.rows(cpu, *rec['inputs'][1:])
            row.update(controller(cpu, rows, page, match))
            row.update(mounted(d, cpu, rec, snap, token) if match else rejected(cpu, log, rec, rows))
        results[k] = row | {'disk_source': disk, 'page_source': origin, 'page_sha256': hash_bytes(page),
                            'medium_before_and_after': out, 'recipe': pinned['recipe'], 'logs': pinned['logs'],
                            'data_mounted': match, 'writes': 0, 'flushes': 0}
    require(len(parents) == 1 and results['mismatch']['page_sha256'] == results['request']['page_sha256'] and
            results['mismatch']['medium_before_and_after'] == results['cut']['medium_before_and_after'],
            'not the expected cross-pair')
    return {'scope': 'Five fresh QEMU TCG processes. A test EFI fixture restores a reconstructed sender page '
            'to a blank synthetic PCI BAR. No persistence over reset or power loss is demonstrated.',
            'firmware': 'Full raw PCI transcript checked before the first kernel PC, including five final BAR enable/restore pairs.',
            'kernel': 'Complete filtered NVMe sequences, callbacks and completions checked against each CPU packet. '
            'Only these additional NVMe trace classes are omitted from the separate legacy VFS replay.',
            'build_sha256': cap.PIN, 'parent_sha256': build.PARENT, 'capture_sha256': CAPTURE,
            'verification_sha256': sha(Path(__file__)), 'guests': results,
            'physical_device': False, 'actual_reset': False, 'durable_storage_proven': False}


if __name__ == '__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--rebuild-inputs', action='store_true')
    args = parser.parse_args()
    data = json.dumps(verify(args.rebuild_inputs), indent=2)+'\n'
    require('/Users/' not in data and '/Volumes/' not in data, 'private output')
    if OUTPUT.exists():
        require(OUTPUT.read_text() == data, 'published result drift')
    else:
        with OUTPUT.open('x') as f:
            f.write(data)
    print(OUTPUT.name, sha(OUTPUT))
