"""Bind private material to an offline report. There is no USB access, real POST test, or matching result."""
import json
import os
import sys

import denali_prematch_bundle as bundle
from denali_prematch_bundle import audit, display, tcg
from denali_protection_evidence import record
from r0 import require, sha
from sources import ROOT

WORK = ROOT/'build/prematch-bundle-sxsltswn'
MANIFEST = 'e4541932be726b28ac384884a71b99ff2586d6a57a188bddab95a55f4cc6aa2a'
CANDIDATE = ROOT/'evidence/denali-prematch-candidate.json'
SOURCES = ('prematch', 'prematch_tcg', 'prematch_post', 'prematch_verify', 'prematch_control', 'prematch_layout',
           'prematch_wide', 'prematch_wide_tcg', 'prematch_wide_verify', 'prematch_console', 'prematch_pixels',
           'prematch_bundle', 'prematch_evidence', 'text_hint_tcg', 'text_hint_bundle', 'text_hint_usb', 'text_hint_receipt',
           'interval_layout', 'interval_loader', 'interval_bundle', 'interval_usb', 'interval_stream', 'interval_console',
           'interval_pixels', 'interval_photo', 'interval_wide', 'interval_wide_tcg', 'protection_tcg', 'protection_evidence')
PATHS = ['tools/denali_'+n+'.py' for n in SOURCES]+[
    'probe/denali_prematch.h', 'probe/test_prematch.c', 'probe/denali_marker_dispatch.c', 'probe/denali_marker_gate.c',
    'probe/denali_interval_wide.inc', 'tests/test_denali_prematch.py']


def verify():
    require(tcg.cal.private(WORK) and sha(WORK/'verified.json') == MANIFEST, 'unexpected bundle')
    item = json.loads((WORK/'verified.json').read_bytes())
    require(item == bundle.manifest(WORK, item['files'], bundle.qualify()), 'other release gates')
    bundle.check_files(WORK, item['files'])
    bundle.rehearsal(WORK, item['files'])
    prior = bundle.baseline()
    require(prior[bundle.PAYLOAD+bundle.previous.STEM] == bundle.previous.tcg.IMAGE and
            prior[bundle.PAYLOAD+bundle.previous.DRIVER] == bundle.previous.EFI and
            prior[bundle.usb.ACTIVE] != item['files'][bundle.usb.ACTIVE], 'different predecessor')
    require(sha(WORK/'verified.json') == MANIFEST and sha(audit.EVIDENCE) == bundle.CONTROL and
            sha(display.EVIDENCE) == bundle.WIDE, 'changed evidence')
    return {'scope': 'Manual single-CPU pre-match candidate, prepared offline. No claim of deployment or hardware execution.',
            'bundle': str(WORK.relative_to(ROOT)), 'manifest_sha256': MANIFEST, 'manifest': item,
            'tcg_sha256': bundle.CONTROL, 'wide_tcg_sha256': bundle.WIDE, 'inputs': {k: sha(ROOT/k) for k in PATHS},
            'manual_entry': bundle.TITLE, 'default': 'cpu-features', 'timeout_ms': -1, 'autoload': False,
            'required_key': 'M', 'args': 'window-auto=0', 'stop': 'S137', 'comparison_bodies': item['layout']['bodies'],
            'steps': {'S049': 'machine_lockdown returned', 'S136': 'POST wrappers returned, before PE_lockdown_iokit',
                      'S137': 'zalloc_iokit_lockdown returned, terminal before StartIOKitMatching'},
            'rehearsal': {'prior': 141, 'after': 146, 'backup': bundle.SWITCH.backup,
                          'prior_payloads': 'placeholders', 'prior_menu_and_new_files': 'real'},
            'field_validation_in_tcg': 'early VM only', 'surface_execution': False, 'install_ready': False}


if __name__ == '__main__':
    os.umask(0o077)
    require(len(sys.argv) == 1, 'local evidence only')
    record(CANDIDATE, verify())
