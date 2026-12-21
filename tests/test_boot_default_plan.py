"""Default boot variable plan; no EFI variable is read or written."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import boot_default
import boot_default_plan as plan


class BootDefaultPlanTest(unittest.TestCase):
    def test_plan_verifies(self):
        result = plan.plan()
        self.assertTrue(result.configured_first)
        self.assertIsNone(result.boot_current_matches)
        self.assertFalse(result.cold_boot_proven)

    def test_option_round_trip(self):
        gpt = plan.install_gpt_plan.plan()
        esp = gpt.partitions[0]
        raw = plan.option_bytes(boot_default.Destination(esp.guid, esp.number, esp.first, esp.sectors))
        selected = boot_default.option(raw)
        self.assertEqual(selected.filename, plan.FILENAME)
        self.assertEqual(selected.destination.guid, esp.guid)


if __name__ == '__main__':
    unittest.main()
