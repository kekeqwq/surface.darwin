from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import denali_timer_usb as usb
from r0 import sha


class TimerUsb(unittest.TestCase):
    def test_switches_menu_last_keeps_exact_backup_and_preserves_existing_payload(self):
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp).resolve()
            root, overlay = workspace/'target', workspace/'overlay'
            old_payload = 'EFI/UniXNU/Payloads/GicMarker.efi'
            new_payload = 'EFI/UniXNU/Payloads/TimerMarker.efi'

            def fixture(base, rel, data):
                p = base/rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(data)
                return sha(p)

            old = {usb.ACTIVE: fixture(root, usb.ACTIVE, b'GIC menu'), old_payload: fixture(root, old_payload, b'GIC')}
            new = {usb.ACTIVE: fixture(overlay, usb.ACTIVE, b'timer menu'),
                   new_payload: fixture(overlay, new_payload, b'timer driver')}
            dev = root.stat().st_dev
            (root/old_payload).write_bytes(b'wrong old payload')
            with self.assertRaises(ValueError):
                usb.stage(root, dev, overlay, old, new, b'GIC menu')
            self.assertFalse((root/usb.BACKUP).exists())
            self.assertFalse((root/new_payload).exists())
            (root/old_payload).write_bytes(b'GIC')
            replace = usb.os.replace

            def switch(source, target):
                self.assertEqual((root/usb.ACTIVE).read_bytes(), b'GIC menu')
                self.assertEqual((root/usb.BACKUP).read_bytes(), b'GIC menu')
                self.assertEqual(sha(root/new_payload), new[new_payload])
                return replace(source, target)

            with patch.object(usb.os, 'replace', side_effect=switch) as changed:
                receipt = usb.stage(root, dev, overlay, old, new, b'GIC menu')
                changed.assert_called_once()
            self.assertEqual(receipt, old | new | {usb.BACKUP: old[usb.ACTIVE]})
            usb.verify(root, receipt, dev)
            self.assertFalse((root/usb.PENDING).exists())

    def test_selects_only_matching_external_physical_media(self):
        part = {'Content': 'DOS_FAT_32', 'VolumeName': usb.VOLUME, 'VolumeUUID': usb.UUID,
                'DeviceIdentifier': 'disk7s1'}
        disk = {'OSInternal': False, 'Size': usb.SIZE, 'DeviceIdentifier': 'disk7', 'Partitions': [part]}
        for rows, expected in (([disk], ('disk7', 'disk7s1')), ([disk, disk], None),
                               ([disk | {'OSInternal': True}], None), ([disk | {'Size': usb.SIZE+512}], None)):
            with patch.object(usb, 'plist', return_value={'AllDisksAndPartitions': rows}):
                if expected:
                    self.assertEqual(usb.find_target(), expected)
                else:
                    with self.assertRaises(ValueError):
                        usb.find_target()
