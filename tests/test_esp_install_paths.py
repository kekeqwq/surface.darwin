from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import esp_install_paths as esp


class InstallPaths(unittest.TestCase):
    def test_required_real_names_and_manual_only(self):
        self.assertEqual(esp.validate_paths(esp.CONFIG, esp.PATHS), sorted(esp.PATHS))
        self.assertEqual(esp.validate_paths(esp.CONFIG, [p.upper() for p in esp.PATHS]), sorted(esp.PATHS))
        for old, wrong in ((esp.ADT, esp.PREFIX+'Payloads/kernel.adt'),
                           (esp.KERNEL, esp.PREFIX+'Payloads/KERNEL.MAC'),
                           (esp.TRUST, esp.PREFIX+'Payloads/KERNEL.TRU'),
                           (esp.DRIVER, esp.PREFIX+'Payloads/DARWINBO.EFI')):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                esp.validate_paths(esp.CONFIG, esp.PATHS-{old}|{wrong})
        with self.assertRaises(ValueError):
            esp.validate_paths(esp.CONFIG, [*esp.PATHS, esp.ADT.upper()])
        with self.assertRaises(ValueError):
            esp.validate_paths(esp.CONFIG.replace(b'timeout = -1', b'timeout = 0'), esp.PATHS)

    def test_menu_requires_driver_registration_without_a_kernel_launch(self):
        markers = '\n'.join(esp.MENU_LINES).encode()
        self.assertEqual(len(esp.menu_observation(markers)), 4)
        for raw in (b'\n'.join(markers.splitlines()[::-1]), markers + b'\nExiting boot services',
                    markers.replace(b'loader v2 installed', b'not installed'), markers+markers):
            with self.assertRaises(ValueError):
                esp.menu_observation(raw)

    def test_nvme_menu_requires_an_actual_nvme_device_path(self):
        menu = '\n'.join(esp.MENU_LINES).encode()
        line = b'BdsDxe: starting Boot0001 "UEFI QEMU NVMe Ctrl DENALISYNTHETIC 1" from PciRoot(0)/NVMe(1,0)'
        self.assertEqual(len(esp.nvme_menu_observation(line+b'\n'+menu)), 5)
        for bad in (line.replace(b'/NVMe(', b'/USB(')+b'\n'+menu,
                    menu+b'\n'+line, line+b'\n'+line+b'\n'+menu, menu):
            with self.assertRaises(ValueError):
                esp.nvme_menu_observation(bad)

    def test_fallback_requires_redundant_name_and_checksum(self):
        short = b'BOOTAA64EFI'
        checksum = 0
        for byte in short:
            checksum = (((checksum >> 1) | ((checksum & 1) << 7)) + byte) & 255
        fields = struct.pack('<13H', *b'BOOTAA64.EFI', 0)
        raw = b'\x41'+fields[:10]+bytes((15, 0, checksum))+fields[10:22]+bytes(2)+fields[22:]
        esp.redundant_lfn(raw, short)
        for offset in (0, 1, 13, 26):
            bad = bytearray(raw)
            bad[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                esp.redundant_lfn(bytes(bad), short)
