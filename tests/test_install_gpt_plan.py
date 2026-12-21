"""Deterministic Denali 1 TB GPT plan; no device or APFS content."""
import os
import tempfile
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import install_gpt
import install_gpt_plan as plan


class GptPlanTest(unittest.TestCase):
    def test_layout_contract(self):
        layout = plan.plan()
        self.assertEqual(layout.disk_sectors, 1953525168)
        self.assertEqual(len(layout.partitions), 2)
        esp, apfs = layout.partitions
        self.assertEqual((esp.type_guid, esp.label, esp.first, esp.last), (install_gpt.ESP_TYPE, 'EFI', 2048, 2099199))
        self.assertEqual((apfs.type_guid, apfs.label, apfs.first), (install_gpt.APFS_TYPE, 'Darwin', 2099200))
        self.assertGreaterEqual(esp.sectors, 260*install_gpt.ALIGN)
        self.assertGreaterEqual(apfs.sectors, 32768*install_gpt.ALIGN)

    def test_observed_geometry_uses_both_headers_and_tables(self):
        with tempfile.TemporaryDirectory() as tmp:
            image = Path(tmp).resolve()/'denali.img'
            layout = plan.plan(plan.DENALI_SECTORS)
            self.assertEqual(layout.disk_sectors*512, 1_024_209_543_168)
            self.assertEqual(layout.partitions[-1].last, 2_000_408_575)
            self.assertEqual(plan.write_image(image, layout), layout)
            self.assertLess(image.stat().st_blocks*512, 1 << 20)
            with self.assertRaises(ValueError):
                install_gpt.match(install_gpt.capture_image(image), plan.plan())

    def test_image_round_trip(self):
        tmp = (Path(__file__).resolve().parents[1]/'build/install-gpt-plan-test.img').resolve()
        if tmp.exists():
            tmp.unlink()
        try:
            layout = plan.plan()
            result = plan.write_image(tmp, layout)
            self.assertEqual(result, layout)
            self.assertEqual(install_gpt.match(install_gpt.capture_image(tmp), layout), layout)
            self.assertLess(os.stat(tmp).st_blocks*512, 1 << 20)  # sparse: only GPT bytes allocated
        finally:
            if tmp.exists():
                tmp.unlink()


if __name__ == '__main__':
    unittest.main()
