"""Redacted replay of the three fixed restart requests, not a live-media or VM entry point."""
import contextlib
import json
import os
import sys

import virt_reset_verify as verify
from r0 import require, sha
from sources import ROOT
from virt_reset_verify import CASES, WORK, io, layout

LEDGER = WORK/'ledger-restart-gate-vwml63s6'
PIN = '0037feee79510af6443b4792fe40148c515ca7d146459087ce4dbc6b6fe422ca'
AUDIT = ROOT/'build/feedback-audit-tGTPWgwm/restart'
CAPTURE = 'ebb3ceffe04a872275c1f43fee25f8e5bc696bfc4e8cd1ee05e908b3ecc62747'
LOG = '3b090e894cebd8ad89d161007b9fd064d17c241f0931ef182f8aace17bb5601f'
SOURCES = ('tools/virt_reset_io.py', 'tools/virt_reset_layout.py', 'tools/virt_reset_power.py', 'tools/virt_reset_trace.py',
           'tools/virt_reset_verify.py', 'tools/virt_detach_io.py', 'tools/virt_detach.py', 'tools/virt_detach_trace.py',
           'tools/virt_late_io.py', 'tools/virt_late_trace.py', 'tools/virt_ticket.py', 'tools/virt_ticket_loss.py',
           'tools/virt_darwin_power.py', 'tools/virt_checkpoint_io.py', 'tools/virt_rng.py', 'tools/commit.py',
           'probe/virt_power.inc', 'probe/virt_ticket_kernel.inc', 'probe/virt_init.c', 'probe/virt_persist.inc')
XNU = {'osfmk/arm64/machine_routines.c': '412d6c3f6e7aa99b4168bb559302feb1c9ad3d2889238d5f2a85f290c03400b5',
       'iokit/Kernel/IOPlatformExpert.cpp': '2dff047ecfb18cdedcdc6f9f97c8fa6f730e088176598865c586b91545f74a56',
       'bsd/kern/kern_shutdown.c': 'da2bd5c24e0729eca4663870ed0af4c5ff048961011c2aadecf5e1d44f827127'}


def evidence():
    require(sha(LEDGER/'verified.json') == PIN and sha(AUDIT/'capture.json') == CAPTURE and
            all(sha(AUDIT/f'{name}.log') == LOG for name in ('first', 'replay', 'cli')) and
            (AUDIT/'first.log').read_text().endswith('verified: '+PIN+'\n'), 'wrong ledger or replay logs')
    capture = json.loads((AUDIT/'capture.json').read_bytes())
    require(capture['capture_only'] is True and capture['exit'] == 0 and capture['ledger'] == LEDGER.name and
            capture['tool_sha256'] == sha(ROOT/'tools/virt_reset_io.py') and
            all(sha(WORK/'tree/.cache/xnu-work'/name) == pin for name, pin in XNU.items()), 'wrong capture or XNU')
    with contextlib.redirect_stdout(sys.stderr):
        result = verify.verify(LEDGER, replay=True)
    require(result['efi'] == io.last.base.reference()['efi'] and sha(LEDGER/'verified.json') == PIN and
            capture['logs'] == {k: result['boots'][k]['logs'] for k in CASES}, 'changed inputs')
    doc = {
        'scope': 'Three independent QEMU TCG processes, original ticket fixture, one CPU, synthetic NVMe only.',
        'ledger': str(LEDGER.relative_to(ROOT)), 'verified_sha256': PIN, 'capture_sha256': CAPTURE,
        'cli_replay_log_sha256': LOG, 'results': result, 'sources': {name: sha(ROOT/name) for name in SOURCES},
        'xnu_sources': XNU, 'kernel_layout_sha256': layout.LAYOUT, 'kernel_inputs': io.base.PINS,
        'generated_power_sha256': sha(WORK/'virt-commit/virt_power.inc'), 'rules': io.CONFIG,
        'last_command': 'restart', 'same_inputs_except_rule': True, 'feedback_profile': False, 'no_reboot': True,
        'finding': [
            'Each PID 1 requested RB_AUTOBOOT through syscall 55 after an ordinary successful scratch unmount.',
            'All three ran normal shutdown including sync; only devfs and md0 were force-unmounted.',
            'Checkpoint write EIO: the callback saw eight RamBlock errors and rejected before the readiness load.',
            'Final read EIO: no RamBlock errors, but cycle_ready was zero. No ticket finish or PSCI reset in either fault.',
            'Both failures returned -1 to halt_all_cpus. Repeated identical self-branch snapshots preceded host SIGTERM.',
            'The clean guest published generation 1 and issued PSCI SYSTEM_RESET. QEMU exited without a second boot.',
            'All NVMe controllers stopped and lost bus mastering. The separate PCI test RAM retained MSE on refusal.',
        ],
        'failed_guest_published_successor': False, 'failed_guest_issued_reset': False,
        'ticket_ram_bus_master_enabled_by_guest': False, 'halt_iterations_are_duration': False,
        'power_loss_test': False, 'torn_write': False, 'flush_failure_injected': False,
        'writable_cold_resume': False, 'second_firmware_boot': False, 'reboot_completed': False,
        'hardware_execution': False, 'usb_staged': False, 'install_ready': False, 'erase_authorized': False,
    }
    text = json.dumps(doc, sort_keys=True, indent=2)+'\n'
    for k in CASES:
        tx = json.loads((LEDGER/k/'run.json').read_bytes())['serial_tx']
        token = tx[1].removeprefix('put ')
        require(len(token) == 16 and tx == io.store.requests('create', token)+['restart'] and token not in text and
                '/Users/' not in text and 'put ' not in text and 'random-seed' not in text, 'private input in report')
    return text


if __name__ == '__main__':
    require(len(sys.argv) == 1, 'no arguments')
    os.umask(0o077)
    sys.stdout.write(evidence())
