"""Reconstruct the fixed pre-HVC XNU pair or recheck its private archive. Never launch QEMU."""
import argparse
import contextlib
import json
import os
import sys
from pathlib import Path

import virt_handoff_xnu_verify as verify
from r0 import require, sha
from sources import ROOT
from virt_handoff_xnu_verify import (
    CASES,
    PLUGIN,
    WORK,
    encoded,
    io,
    prior,
    private_bytes,
    trace,
)

LEDGER = WORK/'ledger-handoff-xnu-a8u8brls'
AUDIT = ROOT/'build/handoff-xnu-audit-_fepfhgg'
VERIFIED = '12b1575bde0edfd0fb24f1eeb979d39ef989c7cdfe65a70df262208919e57c7b'
RECEIPT = '66ba18b3ae4939f7f89beefa850fdf99dfac8457275b6587038092e44ca8f5d4'
CAPTURE = '1bea5791e42f8feb0b7fff6198ac267ccfcbaf9b2e37e2e12a90488cbf07cf7f'
QUALIFY = '434fd8964d51034a6aa75fa9bd9a4a0ee0e61ea869fdb87694dd3c6b197e1cb5'
PROJECTION = '2bb2b4afa9d01e2059d8e5c9182ef918b7a21b769d7627ffdd6c881530b6f167'
PIDS = {'cut': 19142, 'request': 20007}


def receipts():
    io.span.lease.private(AUDIT)
    io.span.lease.private(LEDGER)
    require({p.name for p in LEDGER.iterdir()} == {*CASES, PLUGIN, 'rehearsal.json', 'verified.json'} and
            sha(AUDIT/'capture.py') == CAPTURE and sha(AUDIT/'qualify.py') == QUALIFY and
            private_bytes(AUDIT/'confirmed') == b'observed-first-replay-identical\n', 'not the qualified capture')
    raw = private_bytes(AUDIT/'receipt.json')
    require(prior.apfs.hash_bytes(raw) == RECEIPT, 'different capture receipt')
    receipt = json.loads(raw)
    hashes = {case: prior.original.reset.detach.files(LEDGER/case, prior.FILES) for case in CASES}
    require(raw == encoded({'ledger': LEDGER.name, 'logs': hashes, 'qualification': False,
                            'capture': sha(AUDIT/'collect.json'), 'dry': sha(AUDIT/'dry.json')}), 'different logs')
    sources = io.inputs()
    for phase in ('dry', 'collect'):
        start = json.loads(private_bytes(AUDIT/(phase+'.start')))
        end = json.loads(private_bytes(AUDIT/(phase+'.json')))
        require(start.items() <= end.items() and end['phase'] == phase and end['driver'] == CAPTURE and
                end['sources'] == sources and end['driver_pid'] == 18797 and end['before'] > (12 << 30)+(480 << 20)
                and end['exit'] == 0 and end['seconds'] > 0 and end['stdout'] == sha(AUDIT/(phase+'.out')) and
                end['stderr'] == sha(AUDIT/(phase+'.err')), 'wrong capture or rehearsal')
    require(private_bytes(AUDIT/'dry.out') == private_bytes(LEDGER/'rehearsal.json')+b'\n' and
            private_bytes(AUDIT/'collect.err') == 3*private_bytes(AUDIT/'dry.err'), 'stage drift')
    lines = ['ledger: '+str(LEDGER)]
    for name in CASES:
        result = {'qemu_exit': io.EXIT[name], 'qemu_pid': PIDS[name], 'sent': 6, 'host_signal': None}
        lines.append(f'{name} capture only {result}')
    require(private_bytes(AUDIT/'collect.out') == ('\n'.join(lines)+'\n').encode(), 'different child or exit')
    verified = private_bytes(LEDGER/'verified.json')
    require(prior.apfs.hash_bytes(verified) == VERIFIED and
            all(private_bytes(AUDIT/(k+'.json')) == verified for k in ('observe', 'first', 'replay')),
            'observation, EFI qualification or independent replay drift')
    return receipt, verified


def terminal():
    """Compare the actual instruction observations, not scheduling-dependent register contents."""
    parts = []
    key = f' PC={io.layout.BASE+io.POINTS[0][0]:016x} '.encode()
    stop = (trace.RESET+'\n').encode()
    for case in CASES:
        cpu = (LEDGER/case/'cpu.log').read_bytes()
        require(cpu.count(key) == 1 and cpu.count(stop) == int(case == 'request') and
                cpu.endswith(stop) == (case == 'request'), 'not the recorded terminal split')
        raw = cpu[cpu.index(key):].removesuffix(stop)
        projection = b''.join(s for s in raw.splitlines(keepends=True) if s.startswith((b'@handoff ', b'pci_cfg_write ')))
        require(len(raw) == 3497 and len(projection) == 553 and prior.apfs.hash_bytes(projection) == PROJECTION,
                'wrong pre-HVC projection')
        parts.append(raw)
    require(sum(a != b for a, b in zip(*parts, strict=True)) == 192 and len(stop) == 122, 'different raw tails')
    return {'from_finish_through_pre_hvc_bytes_each': len(parts[0]), 'unequal_bytes_including_registers': 192,
            'identical_plugin_and_pci_line_bytes': 553, 'plugin_and_pci_sha256': PROJECTION,
            'request_only_extra_psci_bytes': len(stop), 'raw_cpu_prefix_identical': False}


def evidence(*, archive=False):
    require(type(archive) is bool and os.geteuid() != 0, 'non-root fixed replay')
    receipt, expected = receipts()
    with contextlib.redirect_stdout(sys.stderr):
        raw = verify.reconstruct(LEDGER, rebuild=False) if archive else verify.qualify(LEDGER, replay=True)
    require(raw == expected, 'different observations')
    record = json.loads(raw)
    verify.compare(record['boots'])
    for case, arm in record['boots'].items():
        require(arm['qemu_pid'] == PIDS[case] and arm['logs'] == receipt['logs'][case], 'mixed guests')
    baseline = json.loads(io.REFERENCE.read_bytes())
    xnu = baseline['xnu_sources']
    require(all(sha(WORK/'tree/.cache/xnu-work'/name) == pin for name, pin in xnu.items()), 'XNU source drift')
    modules = (Path(__file__).name, 'virt_handoff_xnu_verify.py', 'virt_handoff_xnu_trace.py', 'virt_detach_trace.py',
               'virt_flush_restart_trace.py', 'virt_late_trace.py', 'virt_late_verify.py', 'virt_feedback_trace.py',
               'virt_reset_power.py', 'virt_ticket.py', 'virt_rng.py', 'commit.py', 'virt_darwin_power.py')
    sources = io.inputs() | {'tools/'+name: sha(ROOT/'tools'/name) for name in modules}
    doc = {
        'scope': 'Two independent single-core QEMU virt preflight guests on private 64 MiB synthetic NVMe media.',
        'preflight_reference_sha256': io.PIN, 'qemu_sha256': io.span.QEMU, 'capture_sha256': RECEIPT,
        'capture_driver_sha256': CAPTURE, 'qualification_driver_sha256': QUALIFY, 'verified_sha256': VERIFIED,
        'sources': sources, 'xnu_sources': xnu, 'results': record, 'terminal': terminal(),
        'cut': 'The QEMU instruction execution callback exits this child with 86 before executing the final HVC.',
        'request': 'Same callback returns; QEMU logs PSCI SYSTEM_RESET. -no-reboot ends this child with 0.',
        'sampling': 'Read the original VALID comparison operand and Command readback, not a new copy of the BAR page.',
        'observer_builds_per_rehearsal': 2, 'guest_efi_unchanged': True, 'stop_executed_in_each_guest': True,
        'xnu_executed': True, 'pid1_executed': True, 'no_reboot': True, 'generation': 0,
        'second_firmware_boot': False, 'next_generation_takeover': False, 'guest_reboot_completed': False,
        'writable_cold_resume': False, 'cold_mount_tested': False, 'physical_power_loss': False,
        'usb_staged': False, 'hardware_execution': False, 'install_ready': False, 'erase_authorized': False,
    }
    text = encoded(doc)
    require(not any(s in text for s in (b'put ', b'serial_tx', b'random-seed', b'/Users/', b'/nix/', b'/Volumes/')) and
            receipts() == (receipt, expected), 'private material or changed archive')
    return doc


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--archive', action='store_true', help='reparse the qualified inputs without compiling or staging')
    args = parser.parse_args()
    os.umask(0o077)
    print(encoded(evidence(archive=args.archive)).decode())
