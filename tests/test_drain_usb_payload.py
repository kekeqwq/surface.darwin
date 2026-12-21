"""Inert archive bytes only; no mounted media, real PE or EFI execution."""
import hashlib
import io
import sys
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import drain_usb_payload as p


class Package(unittest.TestCase):
    def setUp(self):
        self.image = b'D'*6656
        self.enterContext(patch.object(p, 'DENALI', hashlib.sha256(self.image).hexdigest()))

    def test_exact_deterministic_fallback_file(self):
        payload = p.archive(self.image)
        self.assertEqual(p.archive(self.image), payload)
        p.verify(payload, self.image)
        with zipfile.ZipFile(io.BytesIO(payload)) as f:
            self.assertEqual(f.namelist(), ['EFI/BOOT/BOOTAA64.EFI'])
            self.assertEqual(f.read(p.EFI_NAME), self.image)

    def test_wrong_image_or_unsafe_or_additional_path_cannot_be_accepted(self):
        with self.assertRaisesRegex(ValueError, 'exact Denali PE'):
            p.archive(b'B'*6656)
        for label in ('../BOOTAA64.EFI', 'EFI/BOOT/BOOTX64.EFI', 'unrelated.txt'):
            payload = io.BytesIO(p.archive(self.image))
            with zipfile.ZipFile(payload, 'a') as package:
                package.writestr(label, b'bad')
            with self.assertRaisesRegex(ValueError, 'only the byte-exact EFI fallback path'):
                p.verify(payload.getvalue(), self.image)
        with self.assertRaisesRegex(ValueError, 'deterministic'):
            p.verify(p.archive(self.image)+b'extra', self.image)


if __name__ == '__main__':
    unittest.main()
