"""Manual P2 export guards; never writes an ESP or executes EFI."""
import hashlib
import json
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import pci_entry as p


class Export(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.report = self.root/'report.json'
        self.out = self.root/'p2-manual'
        self.enterContext(patch.object(p, 'EVIDENCE', self.report))
        self.enterContext(patch.object(p, 'EXPORT', self.out))
        self.image = b'D'*5120
        self.control = b'C'*5120
        self.data = json.dumps({'images': {k: {'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()}
                                            for k, data in (('denali', self.image), ('tcg', self.control))}}).encode()
        self.report.write_bytes(self.data)
        for name in ('denali0', 'denali1', 'tcg0'):
            (self.root/name).mkdir()
            (self.root/name/('tcg.efi' if name == 'tcg0' else 'denali.efi')).write_bytes(
                self.control if name == 'tcg0' else self.image)

    def test_local_manual_only_and_no_replacement(self):
        image = p.export_manual(self.root, self.data)
        self.assertEqual(image, self.out/'DenaliP2.efi')
        self.assertEqual(list(self.out.iterdir()), [image])
        self.assertEqual(image.read_bytes(), self.image)
        self.assertEqual(stat.S_IMODE(image.stat().st_mode), 0o400)
        with self.assertRaises(FileExistsError):
            p.export_manual(self.root, self.data)
        self.assertEqual(image.read_bytes(), self.image)

    def test_unaccepted_build_report(self):
        with self.assertRaisesRegex(ValueError, 'exact accepted build'):
            p.export_manual(self.root, self.data+b'\n')
        self.assertFalse(self.out.exists())

    def test_mixed_or_unequal_rebuild_rejected(self):
        first = self.root/'denali0/denali.efi'
        second = self.root/'denali1/denali.efi'
        for path, bad in ((first, self.control), (second, self.control), (first, self.image[:-1])):
            with self.subTest(path=path.name, length=len(bad)):
                path.write_bytes(bad)
                with self.assertRaisesRegex(ValueError, 'twice-rebuilt Denali'):
                    p.export_manual(self.root, self.data)
                path.write_bytes(self.image)
                self.assertFalse(self.out.exists())

    def test_symlink_output_rejected(self):
        other = self.root/'other'
        other.mkdir()
        self.out.symlink_to(other, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, 'local build tree'):
            p.export_manual(self.root, self.data)
        self.assertEqual(list(other.iterdir()), [])


if __name__ == '__main__':
    unittest.main()
