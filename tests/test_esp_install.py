"""Install ESP assembly from the pinned C2 fileset; no mounted ESP or boot."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import esp_image
import esp_install


class EspInstallTest(unittest.TestCase):
    def test_load_pins_kernel_and_trust(self):
        files = esp_install.load()
        self.assertEqual(set(files), {esp_install.UNIXNU, 'EFI/UniXNU/unixnu.toml',
                                      esp_install.ADT, esp_install.KERNEL, esp_install.TRUST})
        self.assertEqual(len(files[esp_install.KERNEL]), 142606336)
        self.assertEqual(len(files[esp_install.TRUST]), 451264)
        self.assertIn(b'default = "denali"', files['EFI/UniXNU/unixnu.toml'])

    def test_one_gib_image_round_trip(self):
        files = esp_install.load()
        names = esp_image.assign_names(files)
        image = esp_image.build(files, names, sectors=esp_install.SECTORS, fat_sectors=esp_install.FAT_SECTORS)
        self.assertEqual(len(image), esp_install.SECTORS*512)
        esp_image.verify(image, files, names)


if __name__ == '__main__':
    unittest.main()
