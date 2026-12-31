"""Replay two independent, fixed warm-boot ledgers. Never stage a disk or launch a guest."""
import json
import sys
from pathlib import Path

import virt_handoff_chain_verify as verify
from r0 import require, sha
from sources import ROOT
from virt_handoff_chain_verify import ctrl, encoded, get

REPORT = ROOT/'evidence/darwin-handoff-chain-get-tcg.json'
VERIFY = ('virt_handoff_chain_verify.py', 'virt_handoff_chain_bus.py', 'virt_handoff_chain_vfs.py',
          'virt_ticket_catalog.py', 'virt_darwin_trace.py', 'virt_handoff_chain_get_evidence.py')


def compare(control, readback):
    """Compare conclusions, never use one process to supply a missing event in the other."""
    require(control['capture_sha256'] == verify.CONTROL_RECEIPT and readback['capture_sha256'] == verify.GET_RECEIPT and
            control['qemu_pid'] != readback['qemu_pid'] and control['logs']['cpu.log'] != readback['logs']['cpu.log'] and
            control['fields'] == readback['fields'] and control['manifest'] == ctrl.layout.MANIFEST and
            readback['manifest'] == get.image.MANIFEST and control['efi'] == ctrl.prior.expected_efi() and
            readback['efi'] == get.image.expected_efi(), 'mixed processes, inputs or observations')
    changed = sorted(k for k in control['efi'] if control['efi'][k] != readback['efi'][k])
    require(changed == ['EFI/UniXNU/Payloads/'+k for k in ('kernel.macho', 'kernel.macho.trustcache', 'scratch.bin')],
            'unexpected changes between fixtures')
    for case, writes in ((control, False), (readback, True)):
        sender, receiver = case['sender'], case['receiver']
        before, after = case['ticket_window_sha256']
        require(case['psci'] == [list(pair) for pair in verify.CHECKS+[verify.RESET]+verify.CHECKS] and
                case['receiver_byte_offset']-case['reset_byte_offset'] == len(ctrl.sender.RESET)+1 and
                sender['stop_return_row'] < sender['finish_return_row'] < sender['hvc_row'] and
                sender['finish_return_w0'] == 1 and sender['psci_reset_requested'] and sender['successor_published'] and
                sender['candidate_sha256'] == before == receiver['claim_sha256'] and
                receiver['qualification_reads'] == 292 and receiver['fence_w0'] == 0 and
                receiver['claim_row'] < receiver['consume_row'] < receiver['fence_row'] < receiver['fence_return_row'] and
                not receiver['ticket_finish_called'] and not receiver['successor_published'] and
                case['receiver_first_write_observed'] is writes and (before != after) is writes and
                (case['medium_sha256'][0] != case['medium_sha256'][1]) is writes,
                'incomplete reset, claim, fence or media chain')
    zero, live = control['receiver'], readback['receiver']
    require(zero['first_write'] is None and zero['completed_writes_ok'] == zero['flushes_ok'] == 0 and
            zero['commands'] == zero['reads'] == 318 and not zero['controller_stopped'] and
            'candidate_sha256' not in zero and zero['detach'] is None, 'control is not a zero-write mount')
    first = live['first_write']
    require((first['cid'], first['lba'], first['sectors']) == (327, 33976, 16) and
            first['completion'] == first['driver_w0'] == 0 and first['store_w0'] == 1 and
            live['fence_return_row'] < first['driver_row'] < first['return_row'] < live['candidate_row'] <
            live['stop_return_row'] and live['candidate_sha256'] == readback['ticket_window_sha256'][1] and
            live['completed_writes_ok'] == 26 and live['flush_cids'] == [353] and live['final_readback'] == 259 and
            live['readback_4096_eof'] and live['normal_unmount'], 'missing post-fence write or readback')
    # Each fresh disk carries its own random challenge. Never equate the raw sender streams.
    a, b = control['sender'].copy(), readback['sender'].copy()
    require(a.pop('candidate_sha256') != b.pop('candidate_sha256') and a == b, 'unexpected sender difference')
    return {'different_efi_between_processes': changed, 'same_sender_results_except_window_digest': True,
            'control_fence_without_write': True, 'get_first_write_during_vfs_unmount': True}


def evidence():
    inputs = get.inputs()
    require(sha(ctrl.xnu.REFERENCE) == ctrl.xnu.PIN, 'changed preflight reference')
    control = verify.qualify(readback=False)
    readback = verify.qualify(readback=True)
    sources = {k: v for k, v in inputs.items() if not k.startswith('build/')}
    sources.update({'tools/'+k: sha(Path(__file__).with_name(k)) for k in VERIFY})
    result = {
        'scope': 'Two independent single-core QEMU virt TCG processes, each with two boots and one private 64 MiB NVMe.',
        'control': control, 'get': readback, 'comparison': compare(control, readback),
        'sources': sources, 'xnu_sources': json.loads(ctrl.REFERENCE.read_bytes())['xnu_sources'],
        'xnu_cut_reference_sha256': ctrl.PIN, 'preflight_reference_sha256': ctrl.xnu.PIN,
        'qemu_sha256': ctrl.xnu.span.QEMU,
        'warm_argv_sha256': ctrl.COMMAND, 'firmware_pci_sha256': verify.bus.FIRMWARE,
        'row_numbering': 'One-based filtered CPU records per boot; byte offsets start at zero in the process trace.',
        'termination': 'Host SIGTERM after the final receiver prompt, not a guest shutdown or another RESET.',
        'same_efi_within_process': True, 'host_restage': False, 'no_reboot': False, 'instruction_plugin': False,
        'writable_cold_resume': False, 'cold_mount_tested': False, 'physical_power_loss': False,
        'usb_staged': False, 'hardware_execution': False, 'install_ready': False, 'erase_authorized': False,
    }
    raw = encoded(result)
    require(inputs == get.inputs() and not any(v in raw for v in (b'put ', b'serial_tx', b'random-seed', b'boot.id',
            b'/Users/', b'/nix/', b'/Volumes/', b'ledger-chain-', b'build/')), 'private material or changed input')
    return result


if __name__ == '__main__':
    sys.stdout.buffer.write(encoded(evidence()))
