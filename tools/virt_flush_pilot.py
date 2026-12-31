"""Read-only analysis of one completed Flush guest and a separately interrupted control.

This never stages an EFI, executes a saved command, repairs a capture or emits verified.json.
The older healthy run is an input pin only. It is not a second arm of this pilot.
"""
import contextlib
import json
import re
import sys
from pathlib import Path

import apfs
import virt_flush_io as io
import virt_flush_trace as audit
import virt_flush_verify as pair
import virt_late_ro as reference
from r0 import require, sha
from sources import ROOT
from virt_detach_io import commit, guest, store

LEDGER = io.WORK/'ledger-last-flush-8bhza767'
AUDIT = ROOT/'build/feedback-audit-tGTPWgwm/flush'
PINS = {'writer.json': 'd64613dd73f5dd8f505561587febc4eda8b4a9e0c090714192119545f91d8922',
        'writer.log': 'd1eba242c2550a132153c3d9cd6566ba3a033c72dc28f52dcee543c42dfd82c4',
        'record.py': 'b21413ad476be0a0872fd1670462f095a33e109dd5be146aa92f44fc0fbf9e33'}
FILES_PIN = {'flush': 'fb2f9526e91ffaf287cfe7d193964e2a271481946b8c84ef919cccd0c9272acc',
             'control': 'a3bb067a3e91939963fd7e5218e837c040995fd0da596c52eed05dfd5c5d39bb'}
SOURCES = ('tools/virt_flush_io.py', 'tools/virt_flush_trace.py', 'tools/virt_flush_detach.py',
           'tools/virt_flush_verify.py', 'tools/virt_late_trace.py', 'tools/virt_feedback_trace.py',
           'tools/virt_detach_trace.py', 'tools/virt_detach_io.py', 'tools/commit.py')


def inputs():
    io.private(LEDGER)
    require({p.name for p in LEDGER.iterdir()} == {'flush', 'control', 'controls.json'} and
            all(apfs.hash_bytes(pair.private_bytes(AUDIT/k)) == pin for k, pin in PINS.items()), 'wrong failed run')
    status = json.loads((AUDIT/'writer.json').read_bytes())
    log = (AUDIT/'writer.log').read_text()
    require(status['capture_only'] is True and status['exit'] == 1 and status['tool_sha256'] == sha(Path(io.__file__))
            and log.startswith('ledger: '+str(LEDGER)+' ') and log.count('flush captured only ') == 1 and
            'control captured only' not in log and 'ValueError: guest exit, disk or trace budget\ncapture 1 ' in log,
            'not the interrupted pilot')
    require(pair.private_bytes(LEDGER/'controls.json') == json.dumps(pair.CONTROL, sort_keys=True, indent=2).encode(),
            'unexpected host controls')
    files = {}
    for case in io.CASES:
        names = set(io.FILES) if case == 'flush' else set(io.FILES)-{'run.json'}
        hashes = io.detach.files(LEDGER/case, names)
        require(apfs.hash_bytes(json.dumps(hashes, sort_keys=True).encode()) == FILES_PIN[case] and
                (LEDGER/case/'checkpoint.conf').read_bytes() == io.CONFIG[case].encode(), 'changed pilot data')
        files[case] = hashes
    return files


def recorded_recipe():
    require(sha(io.REFERENCE) == io.PIN and sha(io.WORK/'feedback.json') == io.last.base.PIN,
            'changed archived inputs')
    prev = json.loads(io.REFERENCE.read_bytes())['writer']
    path = reference.SOURCE/'control/run.json'
    require(prev['verified_sha256'] == reference.PIN and sha(path) == prev['results']['boots']['control']['logs']['run.json'],
            'previous input pin differs')
    old = json.loads(pair.private_bytes(path))
    rec = json.loads(pair.private_bytes(LEDGER/'flush/run.json'))
    token = rec['serial_tx'][1].removeprefix('put ')
    require(re.fullmatch('[0-9a-f]{16}', token) and rec['serial_tx'] == store.requests('create', token) and
            rec['execution'] == {'qemu_pid': 44710, 'sent': 5, 'host_signal': 'SIGTERM', 'qemu_exit': 0} and
            rec['serial_tx'] != old['serial_tx'] and rec == old | {'serial_tx': rec['serial_tx'], 'execution': rec['execution']}
            and rec['efi'] == prev['results']['efi'] and token not in str(rec['argv']) and
            token.encode() not in commit.fresh() and token.encode() not in commit.inputs(io.WORK), 'wrong pilot recipe')
    manifest = json.loads((io.WORK/'feedback.json').read_bytes())
    require(sha(io.WORK/'virt-commit/virt_commit.cpp') == io.old.PINS['virt-commit/virt_commit.cpp'] and
            manifest['pcs'] == rec['inputs'][2] and
            all(sha(io.WORK/key) == pin for key, pin in manifest['pins'].items()), 'unexpected kernel input')
    return rec, token


def interrupted(s, pcs):
    d = LEDGER/'control'
    raw = (d/'cpu.log').read_text()
    cpu = io.detach.block.unique_entries(raw)
    early, body = cpu.split(f' PC={s[commit.BEGIN]:016x} ')
    rows = audit.trace.rows(cpu, s, pcs)
    events = audit.trace.traffic(body)
    serial = (d/'serial.log').read_bytes()
    require(apfs.hash_bytes('\n'.join(audit.trace.traffic(early)).encode()) == audit.trace.FIRMWARE and
            events == audit.groups()[1][:620] and events[-1] ==
            'pci_nvme_enqueue_req_completion cid 157 cqid 1 dw0 0x0 dw1 0x0 status 0x0' and
            body.count('pci_nvme_read ') == 153 and 'pci_nvme_write ' not in body and 'pci_nvme_flush_ns ' not in body
            and len(rows) == 480 and rows[-1].key == audit.READ and
            not any(r.key in (commit.STOP, commit.FENCE, 'init_start', 'init_receipt') for r in rows) and
            guest.trace.PROMPT.encode() not in serial and guest.trace.READY.encode() not in serial and
            store.read_snapshot(d/'snapshot.zlib') == commit.fresh(), 'wrong interrupted control prefix')
    return {'completed': False, 'last_traced_completion_cid': 157, 'controller_reads_in_prefix': 153,
            'controller_writes_in_prefix': 0, 'controller_flushes_in_prefix': 0, 'reached_prompt': False,
            'run_receipt_present': False, 'snapshot_matches_seed': True, 'last_pc': rows[-1].key}


def evidence():
    files = inputs()
    rec, token = recorded_recipe()
    with contextlib.redirect_stdout(sys.stderr):
        result = audit.inspect(LEDGER/'flush', token, rec)
    partial = interrupted(*rec['inputs'][1:])
    require(inputs() == files and result['output'] in (AUDIT/'writer.log').read_text() and
            result['query_results'] == [1, 3, 3] and result['block0']['xid'] == 6 and result['overlay_pages'] == 31,
            'pilot changed or unexpected result')
    report = {
        'scope': 'Interrupted QEMU TCG pilot; one complete feedback guest, not a qualified pair or a cold mount.',
        'ledger': str(LEDGER.relative_to(ROOT)), 'capture_exit': 1, 'capture_files': PINS, 'logs': files,
        'injection': io.RULE, 'qemu_io_sha256': io.last.QIO, 'prior_recipe_only': io.PIN,
        'host_prefix_write_flush_counts': [[p.count('w'), p.count('f')] for p in io.PREFIXES],
        'host_command_exit_codes': pair.CONTROL, 'sources': {k: sha(ROOT/k) for k in SOURCES},
        'flush': result, 'control_prefix': partial,
        'terminal_bus_sha256': apfs.hash_bytes('\n'.join(audit.TERMINAL).encode()),
        'terminal_cid': 338, 'submitted_nsid': 1, 'flush_ns': 1, 'error_record_nsid': 0, 'opcode': 0,
        'finding': [
            'All 34 writes completed successfully. Explicit Flushes 301 and 303 succeeded; Flush 338 failed.',
            'Submission and flush_ns identify namespace 1. QEMU err_req_status reports nsid 0 on this opcode.',
            'The driver returned -7. STOP skipped all verification reads and emitted no candidate digest.',
            'No generic QEMU aio diagnostic appeared on serial. PID 1 still reported persistence NOT confirmed.',
            'The control capture stopped in initial qualification; it cannot establish a healthy guest outcome.',
        ],
        'paired_verification': False, 'guest_recipe_rebuilt': False, 'old_guest_substituted': False,
        'cold_reader_run': False, 'saved_file_verified_by_mount': False, 'power_loss_test': False,
        'hardware_execution': False, 'usb_staged': False, 'install_ready': False, 'erase_authorized': False,
    }
    text = json.dumps(report, sort_keys=True, indent=2)+'\n'
    require(token not in text and '/Users/' not in text and 'put ' not in text and 'random-seed' not in text,
            'private input in report')
    return text


if __name__ == '__main__':
    require(len(sys.argv) == 1, 'no arguments')
    sys.stdout.write(evidence())
