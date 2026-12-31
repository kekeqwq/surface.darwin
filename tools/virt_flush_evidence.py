"""Recompute the Flush pair. --archive only checks already replayed, pinned records; never stages or qualifies."""
import contextlib
import json
import os
import sys
from pathlib import Path

import apfs
import virt_flush_io as io
import virt_flush_pilot as pilot
import virt_flush_ro as cold
import virt_flush_verify as writer
from r0 import require, sha
from sources import CACHE, ROOT
from virt_feedback_evidence import capture_source

AUDIT = pilot.AUDIT/'paired'
COLD = cold.ROOT/'ledger-last-flush-ro-fq_sha3x'
COLD_PIN = '3c3e7d44d4c15d137aa3fab8d3cdf369b78ebf315c0a89a755f97a43fdb07e55'
PILOT = ROOT/'evidence/darwin-last-flush-pilot.json'
PILOT_PIN = '705b92952926ff909a27c6fa58ee82485588ea0ad78678e236a0c2eb432b912c'
CORE = CACHE/'sp11/unixnu/sp11/drivers/nvme/sp11_nvme_core.c'
CORE_PIN = '6d341c945abe45e3984d48227341b6c2f7605ba6db1b291ca40402af6b208d3d'
SOURCES = (*pilot.SOURCES, 'tools/virt_flush_ro.py', 'tools/virt_flush_pilot.py', 'tools/virt_late_verify.py',
           'tools/virt_detach_mount.py', 'tools/virt_detach_ro.py', 'tools/virt_recover.py', 'tools/virt_feedback_io.py',
           'probe/virt_feedback.h', 'probe/virt_feedback_user.inc', 'probe/virt_ticket_kernel.inc')


RECEIPTS = {'writer': ('d9ab947c92dc89c901906b097bb314c650092996d956f1dd6bee829f7f8d5f1d',
                       '3ab03a752d9f4e1bb24a29bd2f3e8bb3f19d9c1f9b2571b1acddb0e38ee8ae69'),
            'reader': ('9f6ee0a845c7e58052ae7f7f2ad5a20607b8d4a9f71f9bcc767566295f786891',
                       'cca710650a789819abb44e0d56248d7558254b463901d40014e0ff715f52430d')}


def archived(role, ledger, pin, capture):
    """Re-parse the raw logs and snapshots, never execute or stage a saved recipe."""
    if role == 'writer':
        io.private(ledger)
    else:
        cold.reader.private(cold.ROOT, ledger)
    files = {'verified.json', *io.CASES} | ({'controls.json'} if role == 'writer' else set())
    raw = writer.private_bytes(ledger/'verified.json')
    require(apfs.hash_bytes(raw) == pin and {p.name for p in ledger.iterdir()} == files, 'archive drift')
    result = json.loads(raw)
    for case in io.CASES:
        d = ledger/case
        row = result['boots'][case]
        require(io.detach.files(d, capture.FILES) == row['logs'], 'different raw records')
        rec = json.loads((d/'run.json').read_bytes())
        tx = json.loads((cold.SOURCE/case/'run.json').read_bytes())['serial_tx']
        token = tx[1].removeprefix('put ')
        if role == 'writer':
            execution = rec.pop('execution')
            pid = execution.pop('qemu_pid')
            observed = (writer.audit.inspect(d, token, rec) if case == 'flush' else
                        writer.last.inspect(d, 'control', token, rec) | {'cid338_signed_w0': 0, 'flushes_ok': 3})
            observed.update(execution=execution, qemu_pid=pid)
        else:
            snap = cold.store.read_snapshot(cold.SOURCE/case/'snapshot.zlib')
            require(apfs.hash_bytes(snap) == rec['input'] == rec['output'] and rec['source'] == cold.PIN and
                    rec['serial_tx'] == cold.reader.TX, 'not a reader of the pinned snapshot')
            observed = cold.mount.inspect(d, 'clean', rec, snap, token)
            observed.update(qemu_pid=rec['qemu_pid'], output=rec['output'])
        observed['logs'] = io.detach.files(d, capture.FILES)
        require(json.dumps(observed, sort_keys=True) == json.dumps(row, sort_keys=True), 'changed raw observation')
    if role == 'writer':
        snapshots = [cold.store.read_snapshot(ledger/k/'snapshot.zlib') for k in io.CASES]
        require(writer.last.differences(*snapshots) == result['comparison'], 'changed disk comparison')
    return result


def records(role, ledger, pin, verifier, capture, *, archive):
    receipt = AUDIT/(role+'.json')
    record = json.loads(writer.private_bytes(receipt))
    logs = [AUDIT/(role+'-'+name+'.log') for name in ('first', 'replay', 'cli')]
    receipt_pin, log_pin = RECEIPTS[role]
    require(sha(receipt) == receipt_pin and ledger != pilot.LEDGER and sha(ledger/'verified.json') == pin and
            record['exit'] == 0 and
            record['capture_only'] is True and record['ledger'] == ledger.name and
            record['tool_sha256'] == sha(Path(capture.__file__)) and {sha(p) for p in logs} == {log_pin} and
            logs[0].read_text().endswith('verified: '+pin+'\n'), 'wrong receipt, raw capture or replay')
    with contextlib.redirect_stdout(sys.stderr):
        result = archived(role, ledger, pin, capture) if archive else verifier(ledger, replay=True)
    require(sha(ledger/'verified.json') == pin and record['logs'] == {k: v['logs'] for k, v in result['boots'].items()},
            'changed raw logs or result')
    if role == 'writer':
        require(record['controls_sha256'] == result['controls_sha256'] == sha(ledger/'controls.json') and
                result['controls'] == writer.CONTROL, 'wrong pre-capture host controls')
    return {'ledger': str(ledger.relative_to(ROOT)), 'verified_sha256': pin, 'results': result,
            'capture_sha256': sha(receipt), 'replay_log_sha256': sha(logs[0])}


def evidence(*, archive=False):
    require(type(archive) is bool and sha(PILOT) == PILOT_PIN and sha(io.REFERENCE) == io.PIN and sha(io.last.REF) == io.last.PIN and
            sha(CORE) == CORE_PIN and 'opcode == SP11_NVME_NVM_WRITE ? (1u << 30) : 0u' in CORE.read_text(),
            'wrong references or driver')
    pilot_doc = json.loads(PILOT.read_bytes())
    prior = json.loads(io.REFERENCE.read_bytes())
    fb = json.loads(io.last.REF.read_bytes())
    require(pilot_doc['capture_exit'] == 1 and pilot_doc['paired_verification'] is False and
            all(sha(ROOT/k) == h for doc in (pilot_doc, prior, fb) for k, h in doc['sources'].items()) and
            capture_source('tools/virt_darwin_store.py') == fb['store_at_capture'], 'source drift')
    first = records('writer', cold.SOURCE, cold.PIN, writer.verify, io, archive=archive)
    second = records('reader', COLD, COLD_PIN, cold.verify, cold, archive=archive)
    arms = first['results']['boots']
    readers = second['results']['boots']
    cold.compare(readers, arms)
    old = prior['writer']['results']['boots']['late']
    error = arms['flush']
    require(first['results']['efi'] == prior['writer']['results']['efi'] and second['results']['source'] == cold.PIN
            and first['results']['reference'] == io.PIN and old['query_results'] == error['query_results'] and
            old['store_events'][-1] == [3, 34, 3, 1] and error['store_events'][-1] == [3, 34, 2, 1] and
            (old['final_reads'], error['final_reads']) == (259, 0) and
            all(arm['logs'] != pilot_doc['logs']['flush'] and arm['output'] != pilot_doc['flush']['output']
                for arm in arms.values()), 'not an independent pair or wrong failure boundary')
    doc = {
        'scope': 'Four independent QEMU TCG processes, DEVELOPMENT XNU and private PID 1. Synthetic NVMe/APFS only.',
        'writer': first, 'reader': second, 'sources': {k: sha(ROOT/k) for k in SOURCES},
        'reader_tx': cold.reader.TX, 'reader_reference_sha256': cold.reader.READER_PIN,
        'failed_pilot_sha256': PILOT_PIN, 'pilot_used_as_arm': False, 'last_read_reference_sha256': io.PIN,
        'driver_source_sha256': CORE_PIN, 'writer_inputs_identical_except_rule': True,
        'host_prefix_write_flush_counts': [[p.count('w'), p.count('f')] for p in io.PREFIXES],
        'host_command_exit_codes': writer.CONTROL, 'host_qemu_io_sha256': io.last.QIO, 'injection': io.RULE,
        'fault': {'cid': 338, 'opcode': 0, 'submitted_nsid': 1, 'flush_ns': 1, 'error_record_nsid': 0,
                  'status': 0x280, 'driver_signed_w0': -7, 'previous_successful_flush_cids': [301, 303],
                  'terminal_bus_sha256': apfs.hash_bytes('\n'.join(writer.audit.TERMINAL).encode()),
                  'generic_serial_aio_diagnostic': False},
        'finding': [
            'Every write, including the final bitmap, succeeded in each arm. Only the third explicit Flush failed.',
            'QEMU traced NSID 1 in the submission and flush_ns, but nsid 0 in its final request-error event.',
            'Flush failure skipped all readback. Separate last-read EIO ran all 259 reads. Both withheld confirmation.',
            'APFS returned success and PID 1 saw the original syscall 159 return 0 in each guest.',
            'Both fresh read-only guests mounted XID 6 and verified the file and EOF. Neither received its contents.',
            'This measures the captured backend after an error response, not durability after physical power loss.',
        ],
        'flush_failure_injected': True, 'host_supplies_pinned_read_only_claim': True, 'reader_write_fence_armed': False,
        'guest_shutdown': False, 'reset_after_error_tested': False, 'successor_published': False,
        'power_loss_test': False, 'torn_write': False, 'unmount_result_modified': False, 'production_error_propagation': False,
        'writable_cold_resume': False, 'hardware_execution': False, 'usb_staged': False,
        'install_ready': False, 'erase_authorized': False,
    }
    text = json.dumps(doc, sort_keys=True, indent=2)+'\n'
    for case in io.CASES:
        token = json.loads((cold.SOURCE/case/'run.json').read_bytes())['serial_tx'][1].removeprefix('put ')
        require(len(token) == 16 and token not in text and '/Users/' not in text and 'put ' not in text and
                'random-seed' not in text, 'private data in public report')
    return text


if __name__ == '__main__':
    require(sys.argv[1:] in ([], ['--archive']), 'only --archive or full reconstruction')
    os.umask(0o077)
    sys.stdout.write(evidence(archive=bool(sys.argv[1:])))
