"""End-to-end offline readback with one sparse GPT/FAT/APFS image and inert loader."""
import struct
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import install_readback as r
from test_apfs_checkpoint import seal
from test_boot_default import KEY, TARGET, b, load_option, pieces, variable
from test_esp_fat import DATA, DIGEST, SPC, mkfixture
from test_install_apfs import GROUP, build
from test_install_gpt import DISK, EXPECTED, fixture, image_file

ESP, APFS = EXPECTED.partitions
END_BLOCKS = APFS.sectors//r.APFS_FACTOR
TARGET = replace(TARGET, destination=EXPECTED.esp(), capacity_blocks=DISK)
PLAN = r.Plan(EXPECTED, GROUP, DIGEST, TARGET.disk)
VARIABLES = r.Variables(variable((KEY,)), b.BootNext.ABSENT, None,
                        {KEY: b.Variable(7, load_option(path=b''.join(pieces(destination=TARGET.destination))))}, (TARGET,))


def populate(path):
    image_file(path, fixture())
    fat, container = mkfixture(), build()
    for addr in (0, 4):
        nx = bytearray(container[addr])
        struct.pack_into('<Q', nx, 40, END_BLOCKS)
        container[addr] = seal(nx)
    with path.open('r+b') as f:
        for base, factor, blocks in ((ESP.first, 1, fat), (APFS.first, r.APFS_FACTOR, container)):
            for index, raw in blocks.items():
                f.seek((base+factor*index)*512)
                f.write(raw)


class Readback(unittest.TestCase):
    def test_complete_synthetic_image_matches_preference_but_not_hardware(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'candidate.img'
            populate(path)
            path.chmod(0o400)
            result = r.image(path, PLAN, VARIABLES)
            for key in ('configured_first', 'gpt_matches_plan', 'loader_bytes_match'):
                self.assertTrue(result[key])
            for key in ('hardware_identity_verified', 'cold_boot_proven', 'boot_authorized', 'data_writable_verified',
                        'snapshot_verified', 'seal_verified'):
                self.assertFalse(result[key])

    def test_later_stages_cannot_be_inferred_from_an_intact_gpt(self):
        with tempfile.TemporaryDirectory() as tmp:
            for pos, message in (((ESP.first+DATA+3*SPC)*512, 'digest mismatch'),
                                 ((APFS.first+15*r.APFS_FACTOR)*512, 'checksum')):
                with self.subTest(offset=pos):
                    path = Path(tmp)/f'candidate-{pos}.img'
                    populate(path)
                    with path.open('r+b') as f:
                        f.seek(pos)
                        f.write(b'\0'*512)
                    with self.assertRaisesRegex(ValueError, message):
                        r.image(path, PLAN, VARIABLES)

    def test_missing_preference_or_independent_group_fails_after_disk_readback(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'candidate.img'
            populate(path)
            with self.assertRaisesRegex(ValueError, 'expected System/Data pairing'):
                r.image(path, replace(PLAN, group=b'Z'*16), VARIABLES)
            with self.assertRaisesRegex(ValueError, 'absent BootNext not verified'):
                r.image(path, PLAN, replace(VARIABLES, next_boot=None))
            with self.assertRaisesRegex(ValueError, 'wrong or ambiguous media'):
                r.image(path, replace(PLAN, disk_identity=b'Z'*16), VARIABLES)


if __name__ == '__main__':
    unittest.main()
