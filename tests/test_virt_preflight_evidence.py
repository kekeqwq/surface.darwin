"""Reconcile the independent console observation with the exact qualified TCG result."""
import copy
import json
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import virt_preflight_evidence as e

PUBLIC = ROOT/'evidence/darwin-preflight-tcg.json'


def encode(value):
    return (json.dumps(value, indent=2, sort_keys=True)+'\n').encode()


class PreflightEvidence(unittest.TestCase):
    def test_qualified_pair_matches_the_unqualified_projection(self):
        doc = json.loads(PUBLIC.read_bytes())
        obs = json.loads(e.OBSERVATION.read_bytes())
        self.assertEqual(e.sha(PUBLIC), '3a7f8c05ce89179ca3d4feb295c1a9abfcff1d4bdd8f0215321de298b7b43c16')
        self.assertEqual(doc['verified_sha256'], e.PIN)
        self.assertEqual(doc['first_replay_cli_log_sha256'], e.LOG)
        self.assertEqual(doc['qualification_drivers'], e.DRIVERS)
        self.assertEqual(doc['raw_observation_sha256'], e.OBS_PIN)
        self.assertEqual(doc['after_decisions'], obs['after_decisions'])
        self.assertEqual(doc['sources'], {k: e.sha(ROOT/k) for k in doc['sources']})
        self.assertEqual(doc['capture_source_count'], len(obs['capture_sources']))
        self.assertEqual(doc['results'], e.reconcile(encode(obs), encode(doc['results'])))
        for key in ('failed_guest_published_successor', 'failed_guest_issued_reset', 'physical_power_loss',
                    'guest_reboot_completed', 'second_firmware_boot', 'cold_mount_tested', 'writable_cold_resume',
                    'hardware_execution', 'usb_staged', 'install_ready', 'erase_authorized'):
            self.assertIs(doc[key], False)

    def test_no_substitution_between_reports_or_arms(self):
        obs = e.OBSERVATION.read_bytes()
        verified = json.loads(PUBLIC.read_bytes())['results']
        data = encode(verified)
        self.assertEqual(e.reconcile(obs, data), verified)
        for other in (obs, data[:-1], b' '+data, data.replace(b'"allowed": false', b'"allowed": 0'),
                      e.io.REFERENCE.read_bytes(), PUBLIC.read_bytes()):
            with self.assertRaises(ValueError):
                e.reconcile(obs, other)
        with self.assertRaises(ValueError):
            e.reconcile(data, data)
        for case in e.CASES:
            for field in verified['boots'][case]:
                altered = copy.deepcopy(verified)
                del altered['boots'][case][field]
                with self.subTest(case=case, field=field), self.assertRaises(ValueError):
                    e.reconcile(obs, encode(altered))

    @unittest.skipUnless(e.LEDGER.is_dir() and e.AUDIT.is_dir() and os.geteuid() != 0, 'requires private audit')
    def test_archive_never_creates_qualification_or_runs_a_guest(self):
        with (patch.object(e.io, 'collect', side_effect=AssertionError('no capture')),
              patch.object(e.io, 'recipe', side_effect=AssertionError('no staging')),
              patch.object(e.verify, 'verify', side_effect=AssertionError('no qualification'))):
            self.assertEqual(e.evidence(archive=True).encode(), PUBLIC.read_bytes())
