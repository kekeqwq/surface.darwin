"""Recompute both fixed status ledgers and serialize a public, challenge-free projection."""
import contextlib
import json
import os
import sys

import virt_feedback as build
import virt_feedback_io as io
import virt_feedback_ro as cold
import virt_feedback_verify as writer
from r0 import require, sha
from sources import ROOT

AUDIT = ROOT/'build/feedback-audit-tGTPWgwm'
COLD = cold.ROOT/'ledger-feedback-ro-0uxtys1t'
COLD_PIN = '84bc3200ec9c843743e5db62c7c4d88488e699458177d9a86ed0d87c43f4c6f4'
SOURCES = ('probe/virt_feedback.h', 'probe/virt_feedback.inc', 'probe/virt_feedback_user.inc', 'probe/test_feedback.c',
           'tools/virt_feedback.py', 'tools/virt_feedback_io.py', 'tools/virt_feedback_trace.py',
           'tools/virt_feedback_verify.py', 'tools/virt_feedback_ro.py', 'tools/virt_detach_io.py',
           'tools/virt_detach_trace.py', 'tools/virt_detach.py', 'tools/virt_detach_mount.py',
           'tools/virt_darwin.py', 'tools/virt_ticket.py', 'probe/virt_ticket_kernel.inc', 'probe/virt_power.inc',
           'probe/virt_commit.cpp', 'probe/virt_persist.inc', 'probe/virt_init.c', 'probe/virt_recover.inc')


def capture_source(path):
    if path == 'tools/virt_darwin_store.py':
        # The public argument parser gained five flags after the first capture.
        # No change to the build, stage, command or validation paths is allowed.
        old = AUDIT/'store.at-capture'
        marker = b'\ndef main():'
        before, current = old.read_bytes(), (ROOT/path).read_bytes()
        require(before.count(marker) == current.count(marker) == 1 and
                before.partition(marker)[0] == current.partition(marker)[0], 'non-CLI store changes')
        return sha(old)
    return sha(ROOT/path)


def replay(ledger, pin, verifier, role, receipt):
    require(sha(ledger/'verified.json') == pin, 'unexpected ledger pin')
    history = json.loads((AUDIT/receipt).read_bytes())
    require(history['exit'] == 0 and history['capture_only'] is True and history['ledger'] == ledger.name and
            (AUDIT/f'cli-{role}.log').read_bytes() == (AUDIT/f'first-{role}.log').read_bytes(),
            'capture or CLI mismatch')
    if role == 'writer':
        require(all(capture_source('tools/'+p) == h for p, h in history['sources'].items()), 'writer drift')
    else:
        require(sha(ROOT/'tools/virt_feedback_ro.py') == history['tool_sha256'], 'reader drift')
    with contextlib.redirect_stdout(sys.stderr):
        result = verifier(ledger, replay=True)
    require(history['logs'] == {k: v['logs'] for k, v in result['boots'].items()} and sha(ledger/'verified.json') == pin,
            'raw inputs changed since capture')
    return {'ledger': str(ledger.relative_to(ROOT)), 'verified_sha256': pin, 'results': result,
            'capture_sha256': sha(AUDIT/receipt), 'replay_log_sha256': sha(AUDIT/f'cli-{role}.log')}


def evidence():
    history = json.loads((AUDIT/'one.json').read_bytes())
    require(history['exit'] == 0 and history['work'] == io.WORK.name and history['manifest'] == io.PIN and
            all(capture_source(k) == v for k, v in history['source'].items()), 'build provenance')
    sysctl = build.OUT/'tree/.cache/xnu-work/bsd/kern/kern_newsysctl.c'
    require(sha(sysctl) == 'fbb78dab54cd2a07a82563522972cca54db268eabcd7f4615713af300c21697e', 'sysctl ABI source')
    written = replay(cold.SOURCE, cold.PIN, writer.verify, 'writer', 'second.json')
    read = replay(COLD, COLD_PIN, cold.verify, 'reader', 'cold.json')
    cold.compare(read['results']['boots'], written['results']['boots'])
    doc = {
        'scope': 'Four separate QEMU TCG guests. Single-CPU DEVELOPMENT XNU, private static PID 1 and role-0 TCGData.',
        'writer': written, 'reader': read, 'reader_reference_sha256': cold.reader.reader.READER_PIN,
        'sources': {name: sha(ROOT/name) for name in SOURCES}, 'store_at_capture': capture_source('tools/virt_darwin_store.py'),
        'build_receipt_sha256': sha(AUDIT/'one.json'), 'kern_newsysctl_c_sha256': sha(sysctl),
        'build': {k: v for k, v in io.inputs()['pins'].items() if not k.startswith('md0/')},
        'programs': {k: {'sha256': v[0], 'cdhash': v[1], 'path': v[2]} for k, v in
                     {'init': build.INIT, 'job': build.guest.PROGRAMS['job']}.items()},
        'injection': io.RULE, 'reader_tx': cold.reader.reader.TX, 'writer_inputs_identical_except_rule': True,
        'interface': {'name': 'kern.denali_store_receipt', 'syscall': 274, 'read_only': True, 'pid': 1,
                      'bytes': 4, 'values': {'0': 'unavailable', '1': 'pending', '2': 'readback checked and stopped',
                                             '3': 'I/O failure; persistence not confirmed'},
                      'sample_order': ['before create', 'after ordinary unmount and md0 check', 'after child and wait4'],
                      'user_stages': {'104': 'sample index, value, bytes, syscall result', '105': 'checked flag, value'}},
        'finding': [
            'Original syscall 159 and VFS checks returned zero in both arms. No storage or unmount result was changed.',
            'MAC saw three four-byte read requests per writer, without a new value. Copyout and PID 1 receipts agree.',
            'The success indication was withheld during the readback and until the controller stopped.',
            'One failed NVMe data command and seven subsequent local rejections produced an explicit failure in PID 1.',
            'Only the checked arm was readable by name in a separate cold reader. This correlation is for this pair only.',
        ],
        'host_supplies_pinned_read_only_claim': True, 'reader_write_fence_armed': False,
        'hardware_execution': False, 'usb_staged': False, 'install_ready': False, 'erase_authorized': False,
        'power_loss_test': False, 'torn_write': False, 'guest_shutdown': False, 'successor_published': False,
        'writable_cold_resume': False, 'production_error_propagation': False, 'unmount_result_modified': False,
    }
    text = json.dumps(doc, sort_keys=True, indent=2)+'\n'
    for k in io.CASES:
        token = json.loads((cold.SOURCE/k/'run.json').read_bytes())['serial_tx'][1].removeprefix('put ')
        require(len(token) == 16 and token not in text and '/Users/' not in text and 'put ' not in text and
                'random-seed' not in text, 'private input in public result')
    return text


if __name__ == '__main__':
    require(len(sys.argv) == 1, 'no arguments')
    os.umask(0o077)
    sys.stdout.write(evidence())
