"""Pinned ticket Flush/restart replay. Never runs a VM or receives a storage path."""
import contextlib
import json
import os
import sys
from pathlib import Path

import apfs
import virt_flush_restart_verify as verify
import virt_reset_evidence as old
from r0 import require, sha
from sources import ROOT
from virt_flush_restart_verify import CASES, WORK, audit, io, private_bytes

AUDIT = ROOT/'build/feedback-audit-tGTPWgwm/flush-restart-MwL4Vu0H'
LEDGER = WORK/'ledger-flush-restart-01vimv37'
PIN = '61b478fb09c295a6ef563d1e366d3b455db8f79a374be287b06ff8269ebaccbf'
CAPTURE = '9c862976fc94d65a56d09bdc41bf81310272b33c3ab0e2ea1de95d68865cac4e'
LOG = '9d8f3a0ff47b33f834691dbf531c759be838161ad736ffec0fe0ae0766db280b'
SOURCES = ('tools/virt_flush_restart_io.py', 'tools/virt_flush_restart_trace.py',
           'tools/virt_flush_restart_verify.py', 'tools/virt_reset_evidence.py')


def archived():
    """Reparse a fixed, previously qualified pair without staging EFI or creating a new qualification."""
    io.reset.base.loss.t.private(WORK, LEDGER)
    raw = private_bytes(LEDGER/'verified.json')
    require(apfs.hash_bytes(raw) == PIN and {p.name for p in LEDGER.iterdir()} ==
            {*CASES, 'controls.json', 'verified.json'}, 'unexpected archive')
    expected = json.loads(raw)
    controls = private_bytes(LEDGER/'controls.json')
    require(controls == json.dumps(verify.CONTROL, sort_keys=True, indent=2).encode() and
            apfs.hash_bytes(controls) == expected['controls_sha256'], 'wrong controls')
    common, boots, snapshots = None, {}, []
    for case in CASES:
        d = LEDGER/case
        hashes = io.reset.detach.files(d, io.FILES)
        require(hashes == expected['boots'][case]['logs'] and
                (d/'checkpoint.conf').read_bytes() == io.CONFIG[case].encode(), 'capture drift')
        rec = json.loads((d/'run.json').read_bytes())
        execution = rec.pop('execution')
        pid = execution.pop('qemu_pid')
        token = rec['serial_tx'][1].removeprefix('put ')
        require(rec['efi'] == expected['efi'] and (common is None or rec == common), 'different guest inputs')
        common = rec
        boots[case] = audit.inspect(d, case, token, rec) | {'execution': execution, 'qemu_pid': pid, 'logs': hashes}
        snap = io.reset.store.read_snapshot(d/'snapshot.zlib')
        require(apfs.hash_bytes(snap) == boots[case]['output'] and io.reset.detach.files(d, io.FILES) == hashes,
                'changed raw evidence')
        snapshots.append(snap)
    verify.compare(boots)
    observation = {'boots': boots, 'efi': common['efi'], 'layout': verify.layout.check(common['inputs'][1]),
                   'extra_ticket_returns': io.EXTRA, 'references': io.REFERENCES, 'controls_sha256': apfs.hash_bytes(controls),
                   'comparison': verify.last.differences(*snapshots)}
    require((json.dumps(observation, sort_keys=True, indent=2)+'\n').encode() == raw, 'different recorded observations')
    return expected


def evidence(*, archive=False):
    docs = io.references()
    previous = docs['restart-gate']
    require(type(archive) is bool and sha(LEDGER/'verified.json') == PIN and sha(AUDIT/'capture.json') == CAPTURE and
            all(apfs.hash_bytes(private_bytes(AUDIT/f'{name}.log')) == LOG for name in ('first', 'replay', 'cli')) and
            private_bytes(AUDIT/'first.log').endswith(('verified: '+PIN+'\n').encode()), 'wrong restart ledger or logs')
    capture = json.loads(private_bytes(AUDIT/'capture.json'))
    require(capture['capture_only'] is True and capture['exit'] == 0 and capture['ledger'] == LEDGER.name and
            capture['tool_sha256'] == sha(Path(io.__file__)) and previous['xnu_sources'] == old.XNU and
            all(sha(WORK/'tree/.cache/xnu-work'/k) == h for k, h in old.XNU.items()), 'wrong capture or kernel source')
    with contextlib.redirect_stdout(sys.stderr):
        result = archived() if archive else verify.verify(LEDGER, replay=True)
    require(sha(LEDGER/'verified.json') == PIN and result['efi'] == previous['results']['efi'] and
            capture['controls_sha256'] == result['controls_sha256'] and
            capture['logs'] == {k: result['boots'][k]['logs'] for k in CASES}, 'capture changed')
    doc = {
        'scope': 'Two new single-core QEMU TCG guests on private synthetic NVMe. Original ticket PID 1, no feedback.',
        'ledger': str(LEDGER.relative_to(ROOT)), 'verified_sha256': PIN, 'capture_sha256': CAPTURE,
        'cli_replay_log_sha256': LOG, 'results': result, 'sources': {name: sha(ROOT/name) for name in SOURCES},
        'xnu_sources': old.XNU, 'rules': io.CONFIG, 'kernel_layout_sha256': verify.layout.LAYOUT,
        'same_inputs_except_rule': True, 'last_command': 'restart', 'no_reboot': True,
        'terminal_bus_sha256': apfs.hash_bytes('\n'.join(audit.flush.TERMINAL).encode()),
        'host_command_exit_codes': verify.CONTROL, 'flush_failure_injected': True,
        'finding': [
            'Both completed all 34 writes. Only the third Flush failed in the injected arm: CID 338, opcode 0, status 0x280, W0 -7.',
            'No generic aio diagnostic in either console. Both unmount calls returned 0. Both original PID 1 processes requested restart.',
            'The failure skipped all 259 final reads. At the PE callback RamBlock failures and cycle_ready were both zero.',
            'The callback returned -1 to the XNU halt loop before dispatch or ticket finish. The host stopped only that VM.',
            'NVMe stopped and lost bus mastering in both arms. Separate volatile PCI test RAM retained MSE on rejection.',
            'Only the healthy guest published generation 1, disabled test RAM decoding and requested PSCI SYSTEM_RESET.',
        ],
        'failed_guest_published_successor': False, 'failed_guest_issued_reset': False,
        'feedback_profile': False, 'pid1_received_storage_status': False, 'physical_power_loss': False,
        'cold_mount_tested': False, 'writable_cold_resume': False, 'second_firmware_boot': False,
        'guest_reboot_completed': False, 'hardware_execution': False, 'usb_staged': False,
        'install_ready': False, 'erase_authorized': False,
    }
    text = json.dumps(doc, sort_keys=True, indent=2)+'\n'
    for k in CASES:
        tx = json.loads((LEDGER/k/'run.json').read_bytes())['serial_tx']
        token = tx[1].removeprefix('put ')
        require(len(token) == 16 and tx == io.reset.store.requests('create', token)+['restart'] and token not in text and
                '/Users/' not in text and 'put ' not in text and 'random-seed' not in text, 'private input in report')
    return text


if __name__ == '__main__':
    require(sys.argv[1:] in ([], ['--archive']), 'only --archive or full reconstruction')
    os.umask(0o077)
    sys.stdout.write(evidence(archive=bool(sys.argv[1:])))
