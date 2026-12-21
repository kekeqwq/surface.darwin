"""FAT32 ESP image builder + esp_fat readback; no device or mounted volume."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import esp_image


class EspImageTest(unittest.TestCase):
    def test_round_trip(self):
        files = {
            'EFI/BOOT/BOOTAA64.EFI': b'\x00' * 99328,
            'EFI/UniXNU/unixnu.toml': b'version = 1\n',
            'EFI/UniXNU/Payloads/DenaliShadow.efi': b'D' * 33280,
            'EFI/UniXNU/Payloads/inert-shadow.macho': b'M' * 4096,
            'EFI/UniXNU/Payloads/inert-shadow.macho.adt': b'A' * 11492,
        }
        names = esp_image.assign_names(files)
        self.assertEqual(len(set(names.values())), len(names))
        image = esp_image.build(files, names)
        self.assertEqual(len(image), esp_image.SECTORS * 512)
        esp_image.verify(image, files, names)

    def test_short_name_collision(self):
        names = esp_image.assign_names({
            'EFI/UniXNU/Payloads/inert-shadow.macho': b'1',
            'EFI/UniXNU/Payloads/inert-shadow.macho.adt': b'2'})
        self.assertNotEqual(names['EFI/UniXNU/Payloads/inert-shadow.macho'],
                            names['EFI/UniXNU/Payloads/inert-shadow.macho.adt'])
        self.assertTrue(all(len(v) == 11 for v in names.values()))


if __name__ == '__main__':
    unittest.main()
