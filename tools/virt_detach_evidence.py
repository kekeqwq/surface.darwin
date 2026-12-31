"""Recompute the two fixed, redacted detach ledgers. Do not launch VMs or accept a disk argument."""
import contextlib
import json
import os
import sys

import virt_detach_mount as mounts
import virt_detach_ro as ro
from r0 import require, sha
from sources import ROOT
from virt_detach_io import CASES, PINS, RULE

COLD = ro.ROOT/'ledger-detach-ro-fzn8smz7'
COLD_PIN = 'e8ab83111104766d2b98f69d7300add6eee5b61fe9be66e849982a1af45e3a8f'
DRIVER = ROOT/'build/detach-run-Fb7Wb5El'
SOURCES = ('tools/virt_detach.py', 'tools/virt_detach_io.py', 'tools/virt_detach_trace.py', 'tools/virt_detach_mount.py',
           'tools/virt_detach_ro.py', 'tools/virt_recover.py', 'tools/virt_checkpoint_io.py', 'tools/virt_ticket.py',
           'probe/virt_user.S', 'probe/virt_init.c', 'probe/virt_persist.inc', 'probe/virt_recover.inc',
           'probe/virt_ticket_kernel.inc', 'probe/virt_power.inc')


def check(path, pin, status, verifier, source):
    require(sha(path/'verified.json') == pin, 'historical result mismatch')
    receipt = json.loads((DRIVER/status).read_bytes())
    require(receipt['exit'] == 0 and receipt['capture_only'] is True and receipt['ledger'] == path.name and
            receipt['tool_sha256'] == sha(ROOT/'tools'/source), 'wrong capture version or status')
    with contextlib.redirect_stdout(sys.stderr):
        results = verifier(path, replay=True)
    require(all(receipt['logs'][k] == results['boots'][k]['logs'] for k in CASES) and
            sha(path/'verified.json') == pin, 'raw inputs changed after capture')
    return {'ledger': str(path.relative_to(ROOT)), 'verified_sha256': pin, 'results': results,
            'capture_receipt_sha256': sha(DRIVER/status)}


def evidence():
    writer = check(ro.SOURCE, ro.PIN, 'completed.json', ro.writer.verify, 'virt_detach_io.py')
    reader = check(COLD, COLD_PIN, 'cold.json', mounts.verify, 'virt_detach_ro.py')
    doc = {
        'scope': 'Four independent single-CPU QEMU TCG guests, disposable 64 MiB media, role-0 TCGData and md0.',
        'order': ['eio', 'clean', 'read-only eio clone', 'read-only clean clone'],
        'writer': writer, 'reader': reader, 'writer_inputs': PINS, 'reader_reference_sha256': ro.reader.READER_PIN,
        'sources': {name: sha(ROOT/name) for name in SOURCES},
        'injection': RULE['eio'], 'control_config': RULE['clean'], 'same_writer_inputs_and_serial_challenge': True,
        'reader_serial_tx': ro.reader.TX, 'host_supplies_pinned_read_only_claim': True, 'reader_write_fence_armed': False,
        'controller_error': {'cid': 322, 'nsid': 1, 'lba': 32800, 'bytes': 4096, 'status': 0x280,
                             'sp11_nvme_write_signed_w0': -7, 'native_ufs_store_write': 0, 'direct_io_error': 0xe00002ca},
        'logical_pages_and_lengths': {'VFS_SYNC': ro.writer.barrier.RANGES, 'VFS_UNMOUNT': ro.writer.trace.CLOSE},
        'return_evidence': 'Pinned call targets, actual entry LR, matching caller frame and EL1t continuation W0. '
                           'safedounmount tail-calls dounmount; both share a continuation. No return code for void STOP.',
        'interpretation': [
            'During flags=0 unmount, VFS_SYNC(MNT_WAIT) issued the failed page 2 data write, not its bitmap update.',
            'One completion failed; seven later direct requests returned I/O errors without additional NVMe commands.',
            'VFS_SYNC, outer vflush, VFS_UNMOUNT and syscall 159 returned zero in both guests. This is not a commit receipt.',
            'Failure state 5 suppressed final Flush and ticket readback. Both controllers stopped and cleared bus mastering.',
            'No RESET was requested. Neither arm published a successor. The healthy arm did verify a complete readback.',
            'Both snapshots retain page 176. Only the clean cold mount found the saved name, read 4096 bytes and EOF.',
        ],
        'verifier_note': 'Original logs retained. The added CC.EN disable event after OUT was initially rejected by '
                         'the older ticket projection; it is now checked independently before that projection. '
                         'EL0 pointer-aligned stack residues are checked per exec, not assumed to match unrelated jobs.',
        'first_writer_check_log_sha256': sha(DRIVER/'qualification.log'),
        'hardware_execution': False, 'usb_staged': False, 'install_ready': False, 'erase_authorized': False,
        'physical_power_loss': False, 'torn_write': False, 'guest_shutdown': False,
        'successor_published': False, 'writable_cold_resume': False,
    }
    text = json.dumps(doc, sort_keys=True, indent=2)+'\n'
    for case in CASES:
        token = json.loads((ro.SOURCE/case/'run.json').read_bytes())['serial_tx'][1].removeprefix('put ')
        require(token not in text and str(ROOT) not in text and 'serial.log": "denali>' not in text,
                'private inputs in evidence')
    return text


if __name__ == '__main__':
    require(len(sys.argv) == 1, 'no parameters')
    os.umask(0o077)
    sys.stdout.write(evidence())
