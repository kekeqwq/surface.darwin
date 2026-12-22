from pathlib import Path
import subprocess
import sys
import unittest


class RetiredDrain(unittest.TestCase):
    def test_field_exports_are_rejected_before_accessing_artifacts(self):
        root = Path(__file__).resolve().parents[1]
        for filename, option in [('pci_drain_entry.py', '--export-denali-manual'),
                                 ('drain_usb_payload.py', '--prepare')]:
            with self.subTest(filename=filename):
                p = subprocess.run([sys.executable, '-B', str(root/'tools'/filename), option],
                                   env={'PATH': '/usr/bin:/bin'}, capture_output=True, text=True, timeout=10)
                self.assertEqual(p.returncode, 2)
                self.assertIn('retired drain probe:', p.stderr)
                self.assertIn('not NVMe BAR0 CSTS', p.stderr)
                self.assertFalse(p.stdout)
