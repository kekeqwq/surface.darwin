"""Bind private material to an offline report. No physical media access or field result."""
import json
import os
import sys

import denali_root_loop_bundle as bundle
from denali_protection_evidence import record
from denali_root_loop_bundle import audit, display, tcg
from r0 import require, sha
from sources import ROOT

WORK = ROOT/'build/root-loop-bundle-l44zrsqq'
MANIFEST = '13de551a825e8141a54f42aa0af0e35aa784c5591be84645c0a7634211e4ac71'
CANDIDATE = ROOT/'evidence/denali-root-loop-candidate.json'
SOURCES = ('root_loop', 'root_loop_tcg', 'root_loop_post', 'root_loop_verify', 'root_loop_control', 'root_loop_layout',
           'root_loop_wide', 'root_loop_wide_tcg', 'root_loop_wide_verify', 'root_loop_console', 'root_loop_pixels',
           'root_loop_bundle', 'root_loop_evidence', 'root_loop_gate', 'prematch', 'prematch_layout', 'prematch_tcg',
           'prematch_bundle', 'prematch_verify', 'prematch_wide', 'gic_id_bundle', 'gic_id_usb', 'gic_id_receipt',
           'interval_layout', 'interval_loader', 'interval_bundle', 'interval_usb', 'interval_stream', 'interval_console',
           'interval_pixels', 'interval_photo', 'interval_wide', 'interval_wide_tcg', 'protection_tcg', 'protection_evidence')
PATHS = ['tools/denali_'+n+'.py' for n in SOURCES]+[
    'probe/denali_root_loop.h', 'probe/test_root_loop.c', 'probe/denali_marker_dispatch.c', 'probe/denali_marker_gate.c',
    'probe/denali_interval_wide.inc', 'tests/test_denali_root_loop.py']


def verify():
    require(tcg.cal.private(WORK) and sha(WORK/'verified.json') == MANIFEST, 'unexpected bundle')
    item = json.loads((WORK/'verified.json').read_bytes())
    require(item == bundle.manifest(WORK, item['files'], bundle.qualify()), 'other release gates')
    bundle.check_files(WORK, item['files'])
    bundle.rehearsal(WORK, item['files'])
    prior = bundle.baseline()
    require(len(prior) == 150 and prior[bundle.usb.ACTIVE] == sha(bundle.archive.WORK/'overlay'/bundle.usb.ACTIVE)
            and prior[bundle.PAYLOAD+bundle.previous.STEM] == bundle.previous.tcg.IMAGE and
            prior[bundle.PAYLOAD+bundle.previous.DRIVER] == bundle.previous.EFI and
            prior[bundle.usb.ACTIVE] != item['files'][bundle.usb.ACTIVE], 'different predecessor')
    require(sha(WORK/'verified.json') == MANIFEST and sha(audit.EVIDENCE) == bundle.CONTROL and
            sha(display.EVIDENCE) == bundle.WIDE, 'changed evidence')
    return {'scope': 'Manual single-CPU pre-match candidate, prepared offline. No claim of deployment or hardware execution.',
            'bundle': str(WORK.relative_to(ROOT)), 'manifest_sha256': MANIFEST, 'manifest': item,
            'tcg_sha256': bundle.CONTROL, 'wide_tcg_sha256': bundle.WIDE, 'inputs': {k: sha(ROOT/k) for k in PATHS},
            'manual_entry': bundle.TITLE, 'default': 'cpu-features', 'timeout_ms': -1, 'autoload': False,
            'required_key': 'M', 'args': 'window-auto=0', 'stop': ['S139', 'S140'], 'comparison_bodies': item['layout']['bodies'],
            'steps': {'S049': 'machine_lockdown returned', 'S136': 'POST wrappers returned, before PE_lockdown_iokit',
                      'S137': 'zalloc_iokit_lockdown returned, before StartIOKitMatching',
                      'S138': 'root method entered before the original work-loop call',
                      'S139': 'factory returned null, terminal before root registration',
                      'S140': 'factory returned non-null, terminal before root registration'},
            'rehearsal': {'prior': 150, 'after': 155, 'backup': bundle.SWITCH.backup,
                          'prior_payloads': 'placeholders', 'prior_menu_and_new_files': 'real'},
            'field_validation_in_tcg': 'early VM only', 'surface_execution': False, 'install_ready': False}


if __name__ == '__main__':
    os.umask(0o077)
    require(len(sys.argv) == 1, 'local evidence only')
    record(CANDIDATE, verify())
