"""Synthetic bounded GPT sectors, never opens or writes a block device."""
import os
import struct
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch
from uuid import UUID

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import boot_default as b
import install_gpt as g
from test_boot_default import KEY, TARGET, check, load_option, pieces, variable

DISK = 1 << 28
DISK_ID = UUID('12345678-9012-3456-7890-123456789012').bytes_le
ESP_ID = UUID('f136a371-54cd-4c63-aeac-ad5687a0afe3').bytes_le
APFS_ID = UUID('824dc62b-d176-4487-bcc7-d9078da4e96b').bytes_le
ESP = g.Partition(1, g.ESP_TYPE, ESP_ID, 2048, 1026047, 'EFI')
APFS = g.Partition(2, g.APFS_TYPE, APFS_ID, 1026048, DISK-2049, 'Darwin')
EXPECTED = g.Layout(DISK, DISK_ID, 34, DISK-34, (ESP, APFS))


def table(*parts):
    data = bytearray(16384)
    for p in parts:
        struct.pack_into('<16s16sQQQ72s', data, 128*(p.number-1), p.type_guid, p.guid, p.first, p.last, 0,
                         p.label.encode('utf-16le'))
    return bytes(data)


def header(data, *, backup=False, disk=DISK, guid=DISK_ID, lo=34, hi=None):
    last = disk-1
    here, other, lba = (last, 1, last-32) if backup else (1, last, 2)
    blank = struct.pack('<8sIIIIQQQQ16sQIII', b'EFI PART', 0x10000, 92, 0, 0, here, other, lo,
                        last-33 if hi is None else hi, guid, lba, 128, 128, g.crc(data))
    return (blank[:16]+struct.pack('<I', g.crc(blank))+blank[20:]).ljust(512, b'\0')


def fixture(primary=None, backup=None, *, disk=DISK, guid=DISK_ID):
    mbr = bytearray(512)
    mbr[450] = 0xee
    struct.pack_into('<II', mbr, 454, 1, min(disk-1, 0xffffffff))
    mbr[510:] = b'\x55\xaa'
    primary = table(ESP, APFS) if primary is None else primary
    backup = primary if backup is None else backup
    return g.Capture(disk, bytes(mbr), header(primary, disk=disk, guid=guid), primary, backup,
                     header(backup, disk=disk, guid=guid, backup=True))


def image_file(path, capture):
    last = capture.disk_sectors-1
    with path.open('xb') as file:
        file.truncate(capture.disk_sectors*512)
        for lba, blob in ((0, capture.mbr), (1, capture.primary_header), (2, capture.primary_table),
                          (last-32, capture.backup_table), (last, capture.backup_header)):
            file.seek(lba*512)
            file.write(blob)


class Gpt(unittest.TestCase):
    def test_sparse_image_roundtrip_only_reads_five_gpt_extents(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'planned.img'
            capture = fixture()
            image_file(path, capture)
            path.chmod(0o400)
            before = path.stat()
            with patch.object(g.os, 'pread', wraps=os.pread) as reads:
                got = g.capture_image(path)
            self.assertEqual(got, capture)
            self.assertEqual(g.match(got, EXPECTED), EXPECTED)
            self.assertEqual([c.args[1:] for c in reads.call_args_list],
                             [(512, 0), (512, 512), (16384, 1024), (16384, (DISK-33)*512), (512, (DISK-1)*512)])
            self.assertEqual(sum(c.args[1] for c in reads.call_args_list), 34304)
            self.assertEqual(path.stat().st_mtime_ns, before.st_mtime_ns)

    def test_file_input_rejects_links_partial_blocks_and_short_extents(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root/'planned.img'
            image_file(target, fixture())
            alias = root/'alias'
            alias.symlink_to(target)
            fifo = root/'fifo'
            os.mkfifo(fifo)
            for path in (alias, fifo, root):
                with patch.object(g.os, 'open') as unopened, self.assertRaisesRegex(ValueError, 'non-symlink file'):
                    g.capture_image(path)
                unopened.assert_not_called()
            with patch.object(g.os, 'pread', return_value=bytes(511)), self.assertRaisesRegex(ValueError, 'short GPT image'):
                g.capture_image(target)
            with target.open('ab') as file:
                file.write(b'\0')
            with self.assertRaisesRegex(ValueError, 'integral logical sector count'):
                g.capture_image(target)

    def test_changes_to_offline_image_are_not_accepted(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'planned.img'
            capture = fixture()
            image_file(path, capture)
            original = os.pread

            def mutate(fd, length, offset):
                data = original(fd, length, offset)
                if offset == 0:
                    with path.open('ab') as file:
                        file.write(b'changed')
                return data

            with patch.object(g.os, 'pread', side_effect=mutate), self.assertRaisesRegex(ValueError, 'changed during capture'):
                g.capture_image(path)

    def test_real_partial_backup_with_valid_primary_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'partial.img'
            capture = fixture()
            image_file(path, capture)
            with path.open('r+b') as file:
                file.seek((DISK-1)*512)
                file.write(bytes(512))
            got = g.capture_image(path)
            self.assertEqual(got.primary_header, capture.primary_header)
            with self.assertRaisesRegex(ValueError, 'noncanonical GPT geometry'):
                g.match(got, EXPECTED)

    def test_full_mirror_and_boot_option_destination(self):
        result = g.match(fixture(), EXPECTED)
        dest = result.esp()
        dest.check()
        self.assertEqual((dest.guid, dest.number, dest.start, dest.size), (ESP_ID, 1, 2048, 1024000))
        self.assertEqual(result.partitions[1].label, 'Darwin')
        self.assertEqual(g.inspect(fixture(disk=1 << 34)).disk_sectors, 1 << 34)

    def test_verified_boot_option_uses_exact_gpt_destination(self):
        esp = g.match(fixture(), EXPECTED).esp()
        target = replace(TARGET, destination=esp, capacity_blocks=DISK)
        for dest in (esp, replace(esp, size=esp.size-1), replace(esp, guid=APFS_ID)):
            option = b.Variable(7, load_option(path=b''.join(pieces(destination=dest))))
            args = {'target': target, 'inventory': (target,), 'order': variable((KEY,)), 'options': {KEY: option}}
            if dest == esp:
                self.assertFalse(check(**args).cold_boot_proven)
            else:
                with self.assertRaises(ValueError):
                    check(**args)

    def test_geometry_matches_plan_not_just_identifiers(self):
        for captured in (fixture(disk=DISK+2048), fixture(guid=bytes(range(16))),
                         fixture(table(ESP, replace(APFS, last=APFS.last-2048))),
                         fixture(table(replace(ESP, number=4), APFS))):
            with self.assertRaisesRegex(ValueError, 'match expected'):
                g.match(captured, EXPECTED)

    def test_valid_crc_but_different_mirrors(self):
        stale = table(ESP, replace(APFS, last=APFS.last-2048))
        with self.assertRaisesRegex(ValueError, 'disagree'):
            g.inspect(fixture(backup=stale))
        capture = fixture()
        with self.assertRaisesRegex(ValueError, 'disagree'):
            g.inspect(replace(capture, backup_header=header(capture.backup_table, backup=True, lo=35)))

    def test_hybrid_truncation_wrong_lba_and_crc(self):
        capture = fixture()
        for bad in (replace(capture, mbr=capture.mbr[:462]+b'\x80'+capture.mbr[463:]),
                    replace(capture, primary_header=capture.backup_header),
                    replace(capture, backup_header=capture.backup_header[:511]),
                    replace(capture, backup_table=capture.backup_table[1:]),
                    replace(capture, primary_table=bytes(16384)),
                    replace(capture, disk_sectors=DISK*8),
                    replace(capture, mbr=capture.mbr[:458]+bytes(4)+capture.mbr[462:]),
                    replace(capture, primary_header=capture.primary_header[:16]+bytes(4)+capture.primary_header[20:])):
            with self.assertRaises(ValueError):
                g.inspect(bad)

    def test_partition_roles_bounds_alignment_and_old_layout(self):
        old_type = UUID('ca7d7ccb-63ed-4c53-861c-1742536059cc').bytes_le
        for candidate in (table(ESP), table(ESP, replace(APFS, type_guid=old_type)), table(ESP, replace(APFS, first=4096)),
                          table(ESP, replace(APFS, guid=ESP_ID)), table(ESP, replace(APFS, guid=DISK_ID)),
                          table(ESP, replace(APFS, first=APFS.first+1)), table(ESP, replace(APFS, last=DISK-1)),
                          table(ESP, replace(APFS, label='EFI')), table(ESP, replace(APFS, last=APFS.first+2047)),
                          table(ESP, replace(APFS, first=2048, last=4095, number=4), APFS),
                          table(ESP, APFS)[:-1]+b'\x01'):
            with self.assertRaises(ValueError):
                g.inspect(fixture(candidate))


if __name__ == '__main__':
    unittest.main()
