"""Only synthetic Linux metadata and EFI variable bytes; no Surface access."""
import struct
import sys
import unittest
from pathlib import Path
from uuid import UUID

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import surface_esp as e
from test_boot_default import KEY, TARGET, load_option, pieces


def var(attr, bytes_):
    return (struct.pack('<I', attr)+bytes_).hex()


def fixture(path=None):
    d = TARGET.destination
    return {'variables': {'SecureBoot': var(6, b'\0'), 'SetupMode': var(6, b'\1'),
                          'BootOrder': var(7, struct.pack('<HH', KEY, KEY+1)),
                          'BootCurrent': var(6, struct.pack('<H', KEY)), 'BootNext': None},
            'first': var(7, load_option(path=path)),
            'internal_esps': [[str(UUID(bytes_le=d.guid)), d.number, d.start, d.size]]}


class Esp(unittest.TestCase):
    def test_geometry_is_reported_without_filename_uuid_or_cold_boot_claim(self):
        result = e.audit(fixture())
        self.assertTrue(result['first_matches_internal_esp_geometry'])
        self.assertTrue(result['first_names_candidate_loader'])
        self.assertTrue(result['first_exact_short_path_only'])
        self.assertFalse(result['loader_bytes_verified'] or result['cold_boot_proven'] or result['secure_boot_enabled'])
        self.assertEqual(set(result)&{'uuid', 'file', 'path'}, set())
        alternate = fixture(b''.join(pieces(filename=r'\EFI\LINUX\OS.EFI')))
        self.assertFalse(e.audit(alternate)['first_names_candidate_loader'])
        wrong = fixture()
        wrong['internal_esps'][0][3] += 1
        self.assertFalse(e.audit(wrong)['first_matches_internal_esp_geometry'])

    def test_duplicate_inventory_and_missing_variable_absence_rejected(self):
        for key, bad in (('BootOrder', var(7, struct.pack('<HH', KEY, KEY))), ('BootNext', var(6, b'\x01\0')),
                         ('SecureBoot', var(6, b'\x02')), ('BootCurrent', var(7, b'\1\0'))):
            snap = fixture()
            snap['variables'][key] = bad
            with self.subTest(key=key), self.assertRaises(ValueError):
                e.audit(snap)
        snap = fixture()
        del snap['variables']['BootNext']
        with self.assertRaises(ValueError):
            e.audit(snap)
        snap = fixture()
        snap['internal_esps'] *= 2
        with self.assertRaises(ValueError):
            e.audit(snap)

    def test_wrong_node_order_not_a_short_form_exact_match(self):
        hd, file, end = pieces()
        self.assertFalse(e.audit(fixture(file+hd+end))['first_exact_short_path_only'])
        self.assertFalse(e.audit(fixture(b'\x01\x01\x06\x00\x00\x00'+hd+file+end))['first_exact_short_path_only'])
        for bad in (hd+file, hd+file+b'\x7f\x01\x04\x00'+end, hd+file[:2]+b'\x00\x00'+file[4:]+end):
            with self.assertRaises(ValueError):
                e.audit(fixture(bad))


if __name__ == '__main__':
    unittest.main()
