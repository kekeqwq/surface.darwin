"""Rebuild the public last-read report from two fixed raw captures. No VM or device access."""
import contextlib
import json
import os
import sys

import virt_late_io as io
import virt_late_ro as ro
import virt_late_verify as writer
from r0 import require, sha
from sources import ROOT
from virt_feedback_evidence import capture_source

AUDIT = ROOT/'build/feedback-audit-tGTPWgwm/late'
COLD = ro.ROOT/'ledger-last-read-ro-46ycez7e'
COLD_PIN = '4c6a8e681814487b5e29438bf028e073ee4bbddfbfa93d4859c148d9544796c2'
CONTROL_PIN = '7316f21d4cfb064eb3dd71fd3d17f2a29864904a11cfebccfb73db6587f1bb62'
SOURCES = ('tools/virt_late_io.py', 'tools/virt_late_trace.py', 'tools/virt_late_verify.py', 'tools/virt_late_ro.py',
           'tools/virt_detach_mount.py', 'tools/virt_detach_ro.py', 'tools/virt_recover.py', 'tools/commit.py',
           'tools/virt_ticket_catalog.py', 'tools/apfs_checkpoint.py', 'tools/volume_seal.py', 'tools/os_catalog.py')


def replay(role, ledger, pin, verify, tool):
    receipt = AUDIT/(role+'.json')
    record = json.loads(receipt.read_bytes())
    logs = [AUDIT/(role+'-'+name+'.log') for name in ('first', 'replay', 'cli')]
    require(sha(ledger/'verified.json') == pin and record['exit'] == 0 and record['capture_only'] is True and
            record['ledger'] == ledger.name and record['tool_sha256'] == sha(ROOT/'tools'/tool) and
            len({sha(p) for p in logs}) == 1 and logs[0].read_text().endswith('verified: '+pin+'\n'),
            'missing capture or mismatched replays')
    with contextlib.redirect_stdout(sys.stderr):
        result = verify(ledger, replay=True)
    require(sha(ledger/'verified.json') == pin and record['logs'] == {k: v['logs'] for k, v in result['boots'].items()},
            'unrecognized raw capture')
    return {'ledger': str(ledger.relative_to(ROOT)), 'verified_sha256': pin, 'results': result,
            'capture_sha256': sha(receipt), 'replay_log_sha256': sha(logs[0])}


def evidence():
    require(sha(io.REF) == io.PIN and sha(AUDIT/'qio.json') == CONTROL_PIN, 'wrong reference or host control')
    prior = json.loads(io.REF.read_bytes())
    controls = json.loads((AUDIT/'qio.json').read_bytes())
    require(controls['io'] == sha(ROOT/'tools/virt_late_io.py') and controls['qemu_io'] == io.QIO and
            capture_source('tools/virt_darwin_store.py') == prior['store_at_capture'] and
            all(sha(ROOT/k) == pin for k, pin in prior['sources'].items()), 'capture dependencies changed')
    good = 'read 8192/8192 bytes at offset 50331648'
    require(controls['result'] == {'unarmed': [good]*3, 'second': [good, 'read failed: Input/output error', good]},
            'unexpected read-only control')
    controls = {'qemu_io': io.QIO, 'unarmed_errno': [0, 0, 0], 'arm_on_first_read_errno': [0, 5, 0]}
    first = replay('writer', ro.SOURCE, ro.PIN, writer.verify, 'virt_late_io.py')
    second = replay('reader', COLD, COLD_PIN, ro.verify, 'virt_late_ro.py')
    arms = first['results']['boots']
    readers = second['results']['boots']
    ro.compare(readers, arms)
    old = prior['writer']['results']['boots']['eio']
    lost = prior['reader']['results']['boots']['eio']
    require(first['results']['efi'] == prior['writer']['results']['efi'] and first['results']['reference'] == io.PIN
            and second['results']['source'] == ro.PIN and old['query_results'] == arms['late']['query_results']
            and old['status_message'] == arms['late']['status_message'] and old['cid322_status'] == 0x280
            and not lost['saved'] and lost['selected_xid'] == 4 and readers['late']['saved'], 'wrong comparison')
    doc = {
        'scope': 'Four independent, single-CPU QEMU TCG guests. DEVELOPMENT XNU, private PID 1, synthetic role-0 APFS.',
        'writer': first, 'reader': second, 'reader_tx': ro.reader.TX, 'reader_reference_sha256': ro.reader.READER_PIN,
        'sources': {k: sha(ROOT/k) for k in SOURCES}, 'feedback_reference_sha256': io.PIN,
        'interface': prior['interface'], 'writer_inputs_identical_except_rule': True,
        'injection': io.RULE, 'host_control': controls, 'host_control_sha256': CONTROL_PIN,
        'fault': {'cid': 597, 'nsid': 1, 'lba': 98304, 'bytes': 8192, 'opcode': 2, 'status': 0x281,
                  'driver_signed_w0': -7, 'prior_read_same_lba_cid': 296, 'final_flush_cid': 338,
                  'overlay_tail_zero_in_both_snapshots': True},
        'finding': [
            'Both writers completed 34 writes and three Flushes, with no VFS, syscall 159 or RamBlock error.',
            'CID 7 is the inlined GPT header read. The other 592 commands each have a matched driver return.',
            'Only the last read failed; PID 1 withheld confirmation and no readback digest was emitted in that arm.',
            'Neither arm entered the final RESET path. A digest in the control is not successor publication.',
            'Both independent cold readers selected XID 6 and read the saved 4096 bytes and EOF without writes.',
            'In the separate checkpoint-write experiment the same failure response preceded an absent file at XID 4.',
            'The challenge page matched across this pair, not the whole disks. Unallocated leaf bytes are not records.',
        ],
        'host_supplies_pinned_read_only_claim': True, 'reader_write_fence_armed': False,
        'hardware_execution': False, 'usb_staged': False, 'install_ready': False, 'erase_authorized': False,
        'power_loss_test': False, 'torn_write': False, 'guest_shutdown': False, 'successor_published': False,
        'writable_cold_resume': False, 'production_error_propagation': False, 'unmount_result_modified': False,
        'flush_failure_injected': False, 'reset_after_error_tested': False,
    }
    text = json.dumps(doc, sort_keys=True, indent=2)+'\n'
    for k in io.CASES:
        token = json.loads((ro.SOURCE/k/'run.json').read_bytes())['serial_tx'][1].removeprefix('put ')
        require(len(token) == 16 and token not in text and '/Users/' not in text and 'put ' not in text and
                'random-seed' not in text, 'private input in public evidence')
    return text


if __name__ == '__main__':
    require(len(sys.argv) == 1, 'no arguments')
    os.umask(0o077)
    sys.stdout.write(evidence())
