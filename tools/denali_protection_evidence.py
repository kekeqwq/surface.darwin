"""Publish checksums and observations only. No private paths, kernel bytes, firmware or photographs."""
import json
import os
import sys

import denali_protection_bundle as bundle
from denali_protection_bundle import tcg
from r0 import require, sha
from sources import ROOT

WORK = ROOT/'build/protection-bundle-jv38d5a4'
TCG = ROOT/'evidence/denali-protection-tcg.json'
CANDIDATE = ROOT/'evidence/denali-protection-candidate.json'


def record(path, data):
    raw = json.dumps(data, indent=2, ensure_ascii=False)+'\n'
    require('/Users/' not in raw and '/Volumes/' not in raw, 'private path')
    if path.exists():
        require(path.read_text() == raw, 'different record')
    else:
        with path.open('x') as f:
            f.write(raw)
    print(path.name, sha(path))


def publish():
    manifest = json.loads((WORK/'verified.json').read_bytes())
    require(manifest == bundle.manifest(WORK, manifest['files'], bundle.qualify()), 'unexpected qualification')
    bundle.check_files(WORK, manifest['files'])
    bundle.rehearsal(WORK, manifest['files'])
    first, last = [json.loads((folder/'verified.json').read_bytes()) for folder in (bundle.EARLY, bundle.WINDOW)]
    record(TCG, {
        'scope': 'Diskless TCG guests only. The field image ends early in this VM. Only its separate narrow sibling reaches S049.',
        'field': {k: first[k] for k in ('image', 'filtered_pcs', 'capture', 'tile_rgb_sha256')},
        'narrow': {k: last[k] for k in ('image', 'filtered_records', 'prelude_records', 'capture', 'interval', 'verified_pixels')},
        'same_normalized_efi_except_kernel': True, 'separate_processes': True,
        'twice_each_el1_control_cases': {'counts': 15, 'interval': 18}, 'control_sha256': bundle.CONTROL_PIN,
        'layout': manifest['layout'], 'status': tcg.build.STEPS, 'physical_execution': False})
    sources = ['tools/denali_'+s+'.py' for s in ('interval_live', 'interval_photo', 'interval_control', 'interval_tcg',
               'interval_layout', 'interval_loader', 'interval_bundle', 'interval_usb', 'protection', 'protection_tcg',
               'protection_bundle', 'protection_evidence', 'timer_clear_active_usb', 'counts_usb')]
    record(CANDIDATE, {
        'scope': 'Offline, manual, single-CPU terminal diagnostic. No automatic boot or installation.',
        'bundle': str(WORK.relative_to(ROOT)), 'manifest_sha256': sha(WORK/'verified.json'), 'manifest': manifest,
        'tcg_sha256': sha(TCG), 'inputs': {k: sha(ROOT/k) for k in sources},
        'manual_entry': bundle.TITLE, 'default': 'cpu-features', 'timeout_ms': -1, 'autoload': False,
        'required_key': 'M', 'stop': 'S049', 'changed_body': tcg.FINALIZE, 'comparison_bodies': len(tcg.CHECKS),
        'rehearsal': {'prior': 130, 'after': 135, 'backup': bundle.SWITCH.backup,
                      'prior_payloads': 'placeholders', 'prior_menu_and_new_files': 'real'}})


if __name__ == '__main__':
    os.umask(0o077)
    require(len(sys.argv) == 1, 'offline only')
    publish()
