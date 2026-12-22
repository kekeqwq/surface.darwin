"""Offline acceptance audit; hardware items must stay NOT YET."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import install_acceptance


class InstallAcceptanceTest(unittest.TestCase):
    def test_offline_plans_pass_hardware_pending(self):
        report = install_acceptance.audit()
        self.assertTrue(report['all_offline_pass'])
        readbacks = {name: (detail, status) for name, detail, status in report['offline_plans']}
        observed, status = readbacks['gpt_observed_fixture_readback']
        self.assertEqual((observed['sectors'], status), (2_000_409_264, 'PASS'))
        self.assertEqual(observed['partitions'], [['EFI', 2048, 2099199], ['Darwin', 2099200, 2000408575]])
        self.assertIn('darwinboot_missing_from_legacy_esp_plan', report['install_blockers'])
        self.assertEqual({name: status for name, _, status in report['recorded_rehearsals']},
                         {'synthetic_nvme_cold_menu': 'PASS', 'host_paired_apfs_seed_persistence': 'PASS',
                          'synthetic_nvme_and_host_apfs_same_image': 'PASS'})
        self.assertFalse(report['install_ready'])
        self.assertFalse(report['erase_authorized'])
        self.assertIn('esp_install_image', report['artifacts_presence_only'])
        self.assertNotIn('esp_install_image', readbacks)
        self.assertEqual({name: status for name, status in report['hardware']},
                         {'cold_boot_internal_esp': 'NOT YET', 'root_authentication': 'NOT YET',
                          'data_write_persistence': 'NOT YET', 'login_desktop': 'NOT YET',
                          'p2_usb_probe': 'NOT YET', 'denali_shadow_usb': 'NOT YET'})


if __name__ == '__main__':
    unittest.main()
