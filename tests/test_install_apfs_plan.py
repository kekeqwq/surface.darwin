"""APFS four-role plan; no APFS bytes written."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import install_apfs_plan as plan


class ApfsPlanTest(unittest.TestCase):
    def test_four_roles(self):
        result = plan.plan()
        self.assertEqual(result['roles_present'], ('System', 'Data', 'Preboot', 'Recovery'))
        self.assertTrue(result['system_snapshot_declared'])
        self.assertFalse(result['seal_verified'])
        self.assertFalse(result['boot_authorized'])
        self.assertFalse(result['data_writable_verified'])

    def test_container_must_fill_darwin_partition(self):
        self.assertEqual(plan.plan(container_sectors=plan.install_gpt_plan.plan().partitions[1].sectors),
                         plan.plan())
        with self.assertRaises(ValueError):
            plan.plan(container_sectors=42)


if __name__ == '__main__':
    unittest.main()
