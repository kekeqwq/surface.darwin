"""Replay the fixed TCG preflight pair, or audit its already-qualified records. Never launch QEMU."""
import contextlib
import json
import os
import sys

import apfs
import virt_preflight_capture as capture
from r0 import require, sha
from sources import ROOT
from virt_preflight_capture import AUDIT, CASES, LEDGER, io, private_bytes, verify

PIN = '1dff56cbd1433897dcc0071a6abe00ea177782c721a18436aefe5509ff2131ad'
LOG = '39f902d82aea68c47039728a2c88f32bdd48bb4bdba6db59586d2b517ddad160'
OBSERVATION = ROOT/'evidence/darwin-preflight-capture.json'
OBS_PIN = '9f9df02be4e59eadd0f9eb56b82bca88fdb10a9086d54c9eff0d2902cee9c731'
DRIVERS = {
    'qualify.py': '0a09a6d618f5c17732369f2537a1a6f54f346ebada8b7c09a2a2664be00cdc80',
    'replay.sh': '49ad1265a064b1f29e6cfd8108a74e91b520cb9eaea6366ce4ce8b388f5a1414',
}
FIELDS = {'_cycle_ready': 0x59d081c, '_denali_el0_scratch': 0x595ee90, '_native_ram_block_failures': 0x59902f8}


def check_receipts():
    c = capture.receipt()
    require({p.name for p in LEDGER.iterdir()} == {*CASES, 'controls.json', 'verified.json'} and
            apfs.hash_bytes(private_bytes(LEDGER/'verified.json')) == PIN and sha(OBSERVATION) == OBS_PIN and
            all(apfs.hash_bytes(private_bytes(AUDIT/k)) == h for k, h in DRIVERS.items()) and
            private_bytes(AUDIT/'confirmed') == b'all-three-identical\n', 'wrong qualification or drivers')
    first = private_bytes(AUDIT/'first.log')
    require(apfs.hash_bytes(first) == LOG and first.endswith(f'verified: {PIN}\n'.encode()) and
            first == private_bytes(AUDIT/'replay.log') == private_bytes(AUDIT/'cli.log'), 'unconfirmed replay')
    return c


def reconcile(observation, verified):
    """Two independently produced projections must agree down to the serialized bytes and types."""
    require(apfs.hash_bytes(observation) == OBS_PIN, 'different raw audit')
    doc = json.loads(observation)
    verify.compare(doc['boots'])
    expected = {k: doc[k] for k in ('boots', 'efi', 'controls_sha256', 'comparison', 'site_map_sha256', 'argv_sha256')}
    expected.update(fields=FIELDS, reference=doc['original_restart_sha256'], manifest=doc['manifest_sha256'])
    require((json.dumps(expected, indent=2, sort_keys=True)+'\n').encode() == verified and
            apfs.hash_bytes(verified) == PIN, 'capture and reconstructed pair differ')
    return expected


def evidence(*, archive=False):
    require(type(archive) is bool, 'unknown replay mode')
    c = check_receipts()
    raw = capture.observation().encode()
    require(raw == OBSERVATION.read_bytes(), 'different console or PCI observation')
    result = reconcile(raw, private_bytes(LEDGER/'verified.json'))
    if not archive:
        with contextlib.redirect_stdout(sys.stderr):
            rebuilt = verify.verify(LEDGER, replay=True)
        require(rebuilt == result, 'EFI reconstruction mismatch')
    require(check_receipts() == c, 'unstable capture')
    obs = json.loads(raw)
    sources = c['sources'] | {k: sha(ROOT/k) for k in ('tools/virt_preflight_capture.py', 'tools/virt_preflight_evidence.py',
                                                       'tools/virt_darwin_store.py', 'tools/darwin-store.sh')}
    doc = {
        'scope': 'Single-core TCG storage preflight, two fresh independent guests on synthetic media only.',
        'ledger': obs['ledger'], 'capture_sha256': capture.CAPTURE, 'verified_sha256': PIN,
        'first_replay_cli_log_sha256': LOG, 'qualification_drivers': DRIVERS, 'raw_observation_sha256': OBS_PIN,
        'capture_source_count': len(c['sources']), 'store_before_cli_sha256': capture.STORE, 'sources': sources,
        'xnu_sources': obs['xnu_sources'], 'results': result, 'after_decisions': obs['after_decisions'],
        'rules': io.CONFIG, 'host_command_exit_codes': verify.CONTROL, 'terminal_bus_sha256': obs['terminal_bus_sha256'],
        'common_serial_prefix_length': 6, 'refused_followups': obs['refused_followups'], 'no_reboot': True,
        'finding': [
            'Both ordinary unmount calls returned 0. Both completed all 34 writes, stopped NVMe and revoked bus mastering.',
            'Only the injected third Flush failed (CID 338, opcode 0, status 0x280, W0 -7); it skipped the 259 final reads.',
            'On failure the guest disabled test RAM decoding before the STOP receipt. The BUSY page was not reset.',
            'PID 1 refused both attempts without syscall 55. Each was followed by a fresh read, two statfs calls and both df lines.',
            'The host stopped that guest. Only the healthy arm entered shutdown, published generation 1 and requested RESET.',
        ],
        'failed_guest_published_successor': False, 'failed_guest_issued_reset': False,
        'cold_mount_tested': False, 'writable_cold_resume': False, 'second_firmware_boot': False,
        'guest_reboot_completed': False, 'physical_power_loss': False, 'hardware_execution': False,
        'usb_staged': False, 'install_ready': False, 'erase_authorized': False,
    }
    text = json.dumps(doc, sort_keys=True, indent=2)+'\n'
    for case in CASES:
        tx = json.loads(private_bytes(LEDGER/case/'run.json'))['serial_tx']
        token = tx[1].removeprefix('put ')
        require(len(token) == 16 and tx == verify.audit.requests(case, token) and not any(key in text for key in
                (token, token.encode().hex(), '/Users/', 'put ', 'serial_tx', 'random-seed')), 'private input in report')
    return text


if __name__ == '__main__':
    require(sys.argv[1:] in ([], ['--archive']), 'only --archive or full reconstruction')
    os.umask(0o077)
    sys.stdout.write(evidence(archive=bool(sys.argv[1:])))
