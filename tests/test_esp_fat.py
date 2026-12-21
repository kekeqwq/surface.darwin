"""FAT32 loader and GPT-to-UEFI binding on inert sparse images."""
import hashlib
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import esp_fat as f
from test_boot_default import KEY, TARGET, b, check, load_option, pieces, variable
from test_install_gpt import DISK, EXPECTED, fixture, g, image_file

TOTAL = EXPECTED.partitions[0].sectors
RESERVED, STRIDE = 32, 1024
DATA = RESERVED+2*STRIDE
SPC = 8
CODE = b'efi-test-not-executable'*193
DIGEST = hashlib.sha256(CODE).hexdigest()


def entry(name, cluster, *, size=0, flags=0x10):
    data = bytearray(32)
    data[:11] = name
    data[11] = flags
    struct.pack_into('<H', data, 20, cluster >> 16)
    struct.pack_into('<HI', data, 26, cluster & 0xffff, size)
    return bytes(data)


def mkfixture():
    sectors = {}
    bpb = bytearray(512)
    bpb[:3] = b'\xebX\x90'
    struct.pack_into('<HBHBHHBH', bpb, 11, 512, SPC, RESERVED, 2, 0, 0, 0xf8, 0)
    struct.pack_into('<IIHHIHH', bpb, 32, TOTAL, STRIDE, 0, 0, 2, 1, 6)
    bpb[-2:] = b'\x55\xaa'
    sectors[0] = sectors[6] = bytes(bpb)
    fat = struct.pack('<7I', 0x0ffffff8, 0x0fffffff, 0x0fffffff, 0x0fffffff, 0x0fffffff, 6, 0x0fffffff).ljust(512, b'\0')
    sectors[RESERVED] = sectors[RESERVED+STRIDE] = fat
    for i, e in enumerate((entry(f.PATH[0], 3), entry(f.PATH[1], 4), entry(f.PATH[2], 5, size=len(CODE), flags=0x20))):
        sectors[DATA+SPC*i] = e.ljust(512, b'\0')
    for i in range((len(CODE)+511)//512):
        sectors[DATA+3*SPC+i] = CODE[i*512:i*512+512].ljust(512, b'\0')
    return sectors


def mutate_both_fats(sectors, index, value):
    fat = bytearray(sectors[RESERVED])
    struct.pack_into('<I', fat, index*4, value)
    sectors[RESERVED] = sectors[RESERVED+STRIDE] = bytes(fat)


def check_fat(sectors, **kwargs):
    return f.loader(lambda lba, count: b''.join(sectors.get(i, bytes(512)) for i in range(lba, lba+count)),
                    kwargs.get('total', TOTAL), kwargs.get('digest', DIGEST))


class Esp(unittest.TestCase):
    def test_sparse_gpt_fat_loader_and_boot_option(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'installed.img'
            image_file(path, fixture())
            esp = g.match(g.capture_image(path), EXPECTED).esp()
            with path.open('r+b') as handle:
                for relative, raw in mkfixture().items():
                    handle.seek((esp.start+relative)*512)
                    handle.write(raw)
            reads = []
            with path.open('rb') as handle:
                def reader(relative, count):
                    self.assertLessEqual(relative+count, esp.size)
                    reads.append((relative, count))
                    handle.seek((esp.start+relative)*512)
                    return handle.read(count*512)

                loader = f.loader(reader, esp.size, DIGEST)
            self.assertEqual(loader, CODE)
            self.assertEqual(len(reads), 9)
            target = b.Partition(TARGET.disk, True, g.ESP_TYPE, 512, DISK, esp)
            option = b.Variable(7, load_option(path=b''.join(pieces(destination=esp))))
            result = check(target=target, inventory=(target,), order=variable((KEY,)), options={KEY: option},
                           loader_bytes=loader, expected_sha256=DIGEST)
            self.assertFalse(result.cold_boot_proven)

    def test_checks_bpb_mirrors_and_byte_identity(self):
        with self.assertRaisesRegex(ValueError, 'digest mismatch'):
            check_fat(mkfixture(), digest='0'*64)
        sectors = mkfixture()
        sectors[DATA+3*SPC] = bytes(512)
        with self.assertRaisesRegex(ValueError, 'digest mismatch'):
            check_fat(sectors)
        with self.assertRaisesRegex(ValueError, 'ESP BPB'):
            check_fat(mkfixture(), total=TOTAL-1)
        sectors = mkfixture()
        sectors[6] = bytes(512)
        with self.assertRaisesRegex(ValueError, 'backup FAT32'):
            check_fat(sectors)
        sectors = mkfixture()
        sectors[RESERVED+STRIDE] = bytes(512)
        with self.assertRaisesRegex(ValueError, 'mirrored FAT'):
            check_fat(sectors)

    def test_reject_chains_with_truncation_extra_clusters_or_crosslinks(self):
        for cluster, successor in ((5, 0x0fffffff), (6, 7), (5, 5), (5, 4), (2, 0), (2, 0x0ffffff7)):
            with self.subTest(cluster=cluster, successor=successor), self.assertRaises(ValueError):
                sectors = mkfixture()
                mutate_both_fats(sectors, cluster, successor)
                check_fat(sectors)

    def test_refuses_loader_alias_duplicates_and_wrong_type(self):
        for catalog in (entry(b'OTHER   EFI', 5, size=len(CODE), flags=0x20),
                        entry(b'unixnu  efi', 5, size=len(CODE), flags=0x20),
                        entry(f.PATH[2], 5, size=len(CODE), flags=0x20)*2,
                        entry(b'X          ', 0, flags=0x0f)+entry(f.PATH[2], 5, size=len(CODE), flags=0x20),
                        entry(f.PATH[2], 5, size=len(CODE), flags=0x30), entry(f.PATH[2], 5, size=f.MAX_BYTES+1, flags=0x20)):
            with self.subTest(catalog=catalog), self.assertRaises(ValueError):
                sectors = mkfixture()
                sectors[DATA+2*SPC] = catalog.ljust(512, b'\0')
                check_fat(sectors)


if __name__ == '__main__':
    unittest.main()
