"""FAT32 ESP image assembly for the return-only DenaliShadow diagnostic."""
import hashlib
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))

import denali_shadow_usb as usb
from sources import ROOT


class DenaliShadowUsbTest(unittest.TestCase):
    def test_round_trip(self):
        files = {str(p.relative_to(usb.TREE)): p.read_bytes()
                 for p in sorted(usb.TREE.rglob('*')) if p.is_file()}
        self.assertTrue(files)
        names = usb.assign_names(files)
        self.assertEqual(len(set(names.values())), len(names))  # unique short names
        image = usb.build(files, names)
        self.assertEqual(len(image), usb.SECTORS * 512)
        usb.verify(image, files, names)
        # Independent spot check: BOOTAA64.EFI digest matches the staged bytes.
        self.assertEqual(hashlib.sha256(files['EFI/BOOT/BOOTAA64.EFI']).hexdigest(),
                         '33ea3f5bb7a8707b00ad229c766c6bcd839633885d535574185a8bfd5c1db2ac')

    def test_short_name_collision(self):
        names = usb.assign_names({
            'EFI/UniXNU/Payloads/inert-shadow.macho': b'1',
            'EFI/UniXNU/Payloads/inert-shadow.macho.adt': b'2'})
        self.assertNotEqual(names['EFI/UniXNU/Payloads/inert-shadow.macho'],
                            names['EFI/UniXNU/Payloads/inert-shadow.macho.adt'])


if __name__ == '__main__':
    unittest.main()
