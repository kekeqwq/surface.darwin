"""STOP, PID 1 and PE controls; never a guest capture or a cold-write authorization."""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import virt_preflight_host as host
from r0 import sha

REPORT = ROOT/'evidence/darwin-preflight-host.json'
PIN = '5cdac5f86dc8e70bf5460cde5732bdc1af97964ad4784efd305c6e3075d2ca1d'


class PreflightChain(unittest.TestCase):
    def test_original_boundaries_are_present(self):
        parts = host.fragments()
        for name, needles in {
            'host_store.inc': ['ticketRevoke(stopped)', 'ticketReadback()', 'sp11_nvme_flush(&ctrl)',
                               'cycle_observe(kind, a, b, c);', 'denali_commit_event(3,'],
            'host_observe.inc': ['#include "virt_feedback.inc"', 'denali_feedback_observe(kind, a, b, c);'],
            'host_action.inc': ['sp11_power_dispatch(', 'if (!denali_ticket_finish(', '(void)cycle_hvc('],
            'host_efi.inc': ['TcgReadTicket (Words)', 'Generation = ticket_generation (Words);', '(Cfg[1] != 0)'],
        }.items():
            for token in needles:
                with self.subTest(source=name, token=token):
                    self.assertEqual(parts[name].count(token), 1)
        self.assertNotIn('hvc #0', ''.join(parts.values()))
        self.assertEqual(sha(REPORT), PIN)
        report = json.loads(REPORT.read_bytes())
        generated = parts | {'host_fixture.h': host.fixture()}
        self.assertEqual(report['generated'], {k: host.apfs.hash_bytes(v.encode()) for k, v in generated.items()})
        self.assertEqual(report['sources'], {k: sha(ROOT/k) for k in report['sources']})
        self.assertEqual(report['sp11_sources'], host.SOURCES)
        self.assertEqual(report['builds'], [list(b) for b in host.BUILDS])
        for key in ('performed_reset', 'guest_executed', 'surface_executed', 'apfs_mounted', 'usb_staged',
                    'install_ready', 'erase_authorized'):
            self.assertIs(report[key], False)

    def test_efi_acceptance_does_not_prove_a_previous_reset(self):
        rows = json.loads(REPORT.read_bytes())['cases']
        host.validate(rows)
        clean, lost = rows['clean'], rows['finish_mse_stuck']
        self.assertEqual({k for k in clean if clean[k] != lost[k]}, {'mock_hvc', 'final_command', 'efi_unchanged'})
        self.assertEqual((lost['ram_generation'], lost['mock_hvc'], lost['final_command']), (1, 0, 2))
        self.assertEqual((lost['efi_unchanged'], lost['efi_cleared']), ('unsupported', 'success'))
        self.assertEqual([k for k, r in rows.items() if r['mock_hvc']], ['clean'])
        self.assertEqual({k for k, r in rows.items() if r['efi_cleared'] == 'success'}, {'clean', 'finish_mse_stuck'})
        self.assertEqual(sum(r['park_stage'] == 138 for r in rows.values()), 4)
        self.assertEqual(sum(r['refusals'] == 2 for r in rows.values()), 11)
        self.assertEqual(sum(r['ticket_at_stop'] == 5 for r in rows.values()), 7)
        self.assertEqual(sum(r['ticket_at_stop'] == 6 for r in rows.values()), 4)
        self.assertEqual(sum(r['reboot_requests'] for r in rows.values()), 9)
        self.assertEqual(sum(r['finish_calls'] for r in rows.values()), 6)

    def test_reject_every_altered_case_field(self):
        rows = json.loads(REPORT.read_bytes())['cases']
        for name, row in rows.items():
            with self.subTest(missing=name), self.assertRaises(ValueError):
                host.validate({k: v for k, v in rows.items() if k != name})
            for key, value in row.items():
                change = value ^ 1 if type(value) is int else 'unknown'
                with self.subTest(case=name, field=key), self.assertRaises(ValueError):
                    host.validate(rows | {name: row | {key: change}})
            with self.subTest(case=name, wrong_type=True), self.assertRaises(ValueError):
                host.validate(rows | {name: row | {'mock_hvc': bool(row['mock_hvc'])}})

    @unittest.skipUnless(sys.platform == 'darwin' and host.CORE.is_dir(), 'requires pinned SP11 C cores and macOS SDK')
    def test_stop_to_dispatch_with_in_memory_completion_queue(self):
        result = host.evidence()
        self.assertEqual((json.dumps(result, indent=2, sort_keys=True)+'\n').encode(), REPORT.read_bytes())
