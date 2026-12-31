"""Recheck and bind the field package without access to a removable volume."""
import json
import os
import sys

import denali_text_hint_bundle as bundle
from denali_protection_evidence import record
from denali_text_hint_bundle import tcg
from r0 import require, sha
from sources import ROOT

WORK = ROOT/'build/text-hint-bundle-lc1i_8bs'
TCG = ROOT/'evidence/denali-text-hint-tcg.json'
CANDIDATE = ROOT/'evidence/denali-text-hint-candidate.json'


def publish():
    item = json.loads((WORK/'verified.json').read_bytes())
    require(item == bundle.manifest(WORK, item['files'], bundle.qualify()), 'unexpected qualification')
    bundle.check_files(WORK, item['files'])
    bundle.rehearsal(WORK, item['files'])
    first = json.loads((bundle.EARLY/'verified.json').read_bytes())
    record(TCG, {
        'scope': 'Field image early VM only. Separate narrow guests reached S049. No hardware execution.',
        'field': {k: first[k] for k in ('image', 'filtered_pcs', 'capture', 'tile_rgb_sha256')},
        'narrow_evidence_sha256': tcg.WALK, 'twice_each_el1_control_cases': {'counts': 15, 'interval': 18},
        'control_sha256': bundle.CONTROL_PIN, 'layout': item['layout'], 'physical_execution': False})
    scripts = ('interval_photo', 'interval_layout', 'interval_loader', 'interval_bundle', 'interval_usb',
               'protection', 'protection_tcg', 'protection_bundle', 'protection_evidence', 'protection_usb',
               'timer_clear_active_usb', 'counts_usb', 'hint_live', 'hint_menu', 'hint_receipt', 'hint_usb',
               'hint_local', 'hint_walk', 'hint_walk_verify', 'text_hint', 'text_hint_tcg',
               'text_hint_bundle', 'text_hint_evidence')
    paths = ['tools/denali_'+s+'.py' for s in scripts]
    record(CANDIDATE, {
        'scope': 'Manual single-CPU terminal diagnostic only. No automatic boot or installation.',
        'bundle': str(WORK.relative_to(ROOT)), 'manifest_sha256': sha(WORK/'verified.json'), 'manifest': item,
        'tcg_sha256': sha(TCG), 'inputs': {k: sha(ROOT/k) for k in paths},
        'manual_entry': bundle.TITLE, 'default': 'cpu-features', 'timeout_ms': -1, 'autoload': False,
        'required_key': 'M', 'args': 'window-auto=0', 'stop': 'S049',
        'changed_body': '_arm_vm_prot_init', 'comparison_bodies': len(tcg.CHECKS),
        'rehearsal': {'prior': 136, 'after': 141, 'backup': bundle.SWITCH.backup,
                      'prior_payloads': 'placeholders', 'prior_menu_and_new_files': 'real'}})


if __name__ == '__main__':
    os.umask(0o077)
    require(len(sys.argv) == 1, 'offline only')
    publish()
