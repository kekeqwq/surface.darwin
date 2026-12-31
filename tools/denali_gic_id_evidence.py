"""Offline proof of a manual, standalone GICD read-only survey. Never enumerate or write devices."""
import json
import os
import sys

import denali_gic_id_bundle as bundle
from denali_protection_evidence import record
from r0 import require, sha
from sources import ROOT

WORK = ROOT/'build/gic-id-bundle-nek9v_mr'
MANIFEST = '11aab4b94fad941785ea5e130c3568398dd910e3c46331759d4218f98339e1fb'
CANDIDATE = ROOT/'evidence/denali-gic-id-candidate.json'
TCG = ROOT/'evidence/denali-gic-id-tcg.json'
INPUTS = ['tools/denali_'+k+'.py' for k in ('gic_id', 'gic_id_tcg', 'gic_id_bundle', 'gic_id_evidence',
          'gic_field_bundle', 'handoff_marker', 'gic_survey_tcg', 'shadow', 'timer_clear_active_usb',
          'prematch_live', 'oblique_photo', 'prematch_receipt', 'prematch_usb', 'protection_usb',
          'interval_usb')] + ['tools/marker_live.py', 'tools/marker_rehearsal.py',
          'probe/denali_marker_gate.c', 'probe/denali_marker_dispatch.c', 'probe/denali_marker_confirm.h',
          'tests/test_denali_gic_id.py']+['probe/'+k for k in bundle.survey.PINS | bundle.tcg.FIXTURE]


def reports():
    require(os.geteuid() and bundle.live.bundle.tcg.cal.private(WORK) and sha(WORK/'verified.json') == MANIFEST,
            'wrong local manifest')
    data = json.loads((WORK/'verified.json').read_bytes())
    prior = bundle.baseline()
    control = bundle.controls()
    require(data == bundle.manifest(WORK, data['files']) and len(prior) == 146 and
            data['manual_entry'] == bundle.TITLE and data['gic_writes'] == 0, 'manifest mismatch')
    bundle.check_files(WORK, data['files'])
    bundle.rehearsal(WORK, data['files'])
    audit = {'scope': 'Two repeated diskless EL1 matrices. No board version inferred and no media access.',
             'control_sha256': bundle.TCG, **control}
    release = {'scope': 'Local synthetic single-CPU readout. Three 32-bit GICD loads after manual confirmation. No XNU.',
               'manifest': data, 'manifest_sha256': MANIFEST, 'bundle': str(WORK.relative_to(ROOT)),
               'inputs': {k: sha(ROOT/k) for k in INPUTS}, 'driver_delta': 'embedded page and one console digit only',
               'tcg_report_sha256': bundle.survey.digest((json.dumps(audit, indent=2, ensure_ascii=False)+'\n').encode()),
               'usb_staged': False, 'physical_execution': False, 'general_matching': False,
               'irq_delivery_tested': False, 'install_ready': False}
    return audit, release


if __name__ == '__main__':
    require(len(sys.argv) == 1, 'offline verification only')
    os.umask(0o077)
    audit, release = reports()
    record(TCG, audit)
    require(sha(TCG) == release['tcg_report_sha256'], 'unexpected synthetic result')
    record(CANDIDATE, release)
