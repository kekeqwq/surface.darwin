"""Synthetic Data seed materialization; no content, no APFS, no mount."""
import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import boot_view
import data_seed


class DataSeedTest(unittest.TestCase):
    def test_materialize_and_verify(self):
        plan = {
            '/Library/Preferences': ('directory', 1, boot_view.DIR),
            '/Library/Preferences/com.apple.test.plist': ('keep', 2, boot_view.REG),
            '/Library/Link': ('file_link', 3, boot_view.LINK),
        }
        links = {3: '/System/Library/Link'}
        out = Path('build/data-seed-test')
        if out.exists():
            import shutil
            shutil.rmtree(out)
        try:
            data_seed.materialize(plan, links, out)
            self.assertEqual(data_seed.verify(plan, links, out), 3)
            self.assertTrue((out/'Library/Preferences/com.apple.test.plist').is_file())
            self.assertEqual(os.readlink(out/'Library/Link'), '/System/Library/Link')
        finally:
            if out.exists():
                import shutil
                shutil.rmtree(out)

    def test_missing_or_wrong_kind_rejected(self):
        plan = {'/Library/Preferences': ('directory', 1, boot_view.DIR)}
        out = Path('build/data-seed-test')
        if out.exists():
            import shutil
            shutil.rmtree(out)
        try:
            data_seed.materialize(plan, {}, out)
            (out/'Library/Preferences').rmdir()
            with self.assertRaises(ValueError):
                data_seed.verify(plan, {}, out)
        finally:
            if out.exists():
                import shutil
                shutil.rmtree(out)


if __name__ == '__main__':
    unittest.main()
