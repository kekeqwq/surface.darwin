"""Validate a proposed first-install GPT from bounded byte captures, then bind its ESP.

No device access or partition-writing API. This does not select an installation disk,
validate filesystems, authorize an operation, or prove a default boot. Incomplete or
hybrid GPTs are deliberately rejected rather than repaired or used in degraded mode.
"""
import os
import stat
import struct
import zlib
from dataclasses import dataclass
from itertools import pairwise
from uuid import UUID

from boot_default import Destination
from r0 import require

SECTOR = 512
COUNT = 128
ENTRY = 128
TABLE_BYTES = COUNT*ENTRY
TABLE_SECTORS = TABLE_BYTES//SECTOR
ALIGN = (1 << 20)//SECTOR
ESP_TYPE = UUID('c12a7328-f81f-11d2-ba4b-00a0c93ec93b').bytes_le
APFS_TYPE = UUID('7c3457ef-0000-11aa-aa11-00306543ecac').bytes_le
ZERO = bytes(16)
HEADER = struct.Struct('<8sIIIIQQQQ16sQIII')
PART = struct.Struct('<16s16sQQQ72s')


@dataclass(frozen=True)
class Capture:
    # Bytes must be obtained by an independent reader at these exact locations.
    disk_sectors: int
    mbr: bytes
    primary_header: bytes
    primary_table: bytes
    backup_table: bytes
    backup_header: bytes


@dataclass(frozen=True)
class Partition:
    number: int
    type_guid: bytes
    guid: bytes
    first: int
    last: int
    label: str

    @property
    def sectors(self):
        return self.last-self.first+1


@dataclass(frozen=True)
class Layout:
    disk_sectors: int
    disk_guid: bytes
    first_usable: int
    last_usable: int
    partitions: tuple

    def esp(self):
        (entry,) = (p for p in self.partitions if p.type_guid == ESP_TYPE)
        return Destination(entry.guid, entry.number, entry.first, entry.sectors)


def crc(data):
    return zlib.crc32(data)


def protective_mbr(data, sectors):
    require(type(data) is bytes and len(data) == SECTOR and data[510:] == b'\x55\xaa', 'invalid protective MBR sector')
    entry = data[446:462]
    require(entry[0] == 0 and entry[4] == 0xee and struct.unpack_from('<II', entry, 8) == (1, min(sectors-1, 0xffffffff)) and
            not any(data[462:510]), 'missing full-span protective MBR or hybrid MBR')


def geometry(blob, table, last, *, backup):
    require(type(blob) is bytes and len(blob) == SECTOR and type(table) is bytes and len(table) == TABLE_BYTES,
            'incomplete GPT header or table capture')
    sig, rev, size, hdr_crc, reserved, here, other, lo, hi, guid, lba, count, stride, tbl_crc = HEADER.unpack_from(blob)
    expected = (last, 1, last-TABLE_SECTORS) if backup else (1, last, 2)
    require(sig == b'EFI PART' and rev == 0x10000 and size == HEADER.size and reserved == 0 and not any(blob[size:]) and
            (here, other, lba) == expected and
            2+TABLE_SECTORS <= lo <= hi < last-TABLE_SECTORS and guid != ZERO and
            (count, stride) == (COUNT, ENTRY), 'noncanonical GPT geometry')
    require(crc(blob[:16]+bytes(4)+blob[20:size]) == hdr_crc and crc(table) == tbl_crc, 'GPT header or entry CRC mismatch')
    return guid, lo, hi


def entries(table, lo, hi, disk_guid):
    result = []
    identities = {ZERO, disk_guid}
    for n, (kind, guid, first, last, attr, name) in enumerate(PART.iter_unpack(table), 1):
        if kind == ZERO:
            require((guid, first, last, attr, name) == (ZERO, 0, 0, 0, bytes(72)), 'nonzero inactive GPT slot')
            continue
        require(kind in (ESP_TYPE, APFS_TYPE) and guid not in identities and attr == 0 and
                lo <= first <= last <= hi and first % ALIGN == 0 and (last+1) % ALIGN == 0,
                'unsupported partition, repeated GUID, attributes, or extent')
        name = name.decode('utf-16-le')
        label, delimiter, padding = name.partition('\0')
        require(delimiter and not padding.strip('\0') and label in ('EFI', 'Darwin'), 'unexpected GPT label or padding')
        result.append(Partition(n, kind, guid, first, last, label))
        identities.add(guid)
    result.sort(key=lambda part: part.first)
    require(all(a.last < b.first for a, b in pairwise(result)), 'overlapping GPT partitions')
    # The System, Data and recovery roles must be proved inside APFS separately.
    require(len(result) == 2 and [(p.type_guid, p.label) for p in result] == [(ESP_TYPE, 'EFI'), (APFS_TYPE, 'Darwin')],
            'candidate must have exactly an ESP followed by a single Darwin APFS container')
    require(result[0].sectors >= 260*ALIGN and result[1].sectors >= 32768*ALIGN, 'candidate ESP or container below planning floor')
    return tuple(result)


def inspect(capture):
    require(type(capture) is Capture and type(capture.disk_sectors) is int and
            2*ALIGN <= capture.disk_sectors < (1 << 64)//SECTOR, 'invalid 512-byte logical namespace geometry')
    protective_mbr(capture.mbr, capture.disk_sectors)
    last = capture.disk_sectors-1
    a = geometry(capture.primary_header, capture.primary_table, last, backup=False)
    b = geometry(capture.backup_header, capture.backup_table, last, backup=True)
    require(a == b and capture.primary_table == capture.backup_table, 'primary and backup GPT disagree')
    guid, lo, hi = a
    return Layout(capture.disk_sectors, guid, lo, hi, entries(capture.primary_table, lo, hi, guid))


def audit_image(path, audit):
    """Audit an offline regular-file image through one readonly descriptor.

    Metadata checks reject observable replacement or mutation. This is not file locking and
    does not make a concurrently written image safe. The callback cannot access the fd.
    """
    initial = os.lstat(path)
    require(stat.S_ISREG(initial.st_mode), 'GPT image input must be a regular non-symlink file')
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(path, flags)
    try:
        def seen(s):
            return s.st_dev, s.st_ino, s.st_mode, s.st_size, s.st_mtime_ns, s.st_ctime_ns

        opened = os.fstat(fd)
        require(stat.S_ISREG(opened.st_mode) and seen(opened) == seen(initial) and not opened.st_size % SECTOR,
                'GPT image changed on open or lacks an integral logical sector count')
        sectors = opened.st_size//SECTOR
        require(2*ALIGN <= sectors < (1 << 64)//SECTOR, 'invalid GPT image length')

        def read(lba, length):
            require(type(lba) is int and type(length) is int and 0 <= lba < sectors and
                    0 < length <= min(TABLE_BYTES*2, (sectors-lba)*SECTOR) and not length % SECTOR,
                    'image extent outside media or read budget')
            data = os.pread(fd, length, lba*SECTOR)
            require(len(data) == length, 'short GPT image extent')
            return data

        capture = Capture(sectors, read(0, SECTOR), read(1, SECTOR), read(2, TABLE_BYTES),
                          read(sectors-1-TABLE_SECTORS, TABLE_BYTES), read(sectors-1, SECTOR))
        result = audit(capture, read)
        require(seen(opened) == seen(os.fstat(fd)) == seen(os.lstat(path)), 'GPT image changed during capture')
        return result
    finally:
        os.close(fd)


def capture_image(path):
    """Capture only the 34,304 bytes of protective MBR and both GPT copies."""
    return audit_image(path, lambda capture, _: capture)


def match(capture, expected):
    """Compare against an independently reviewed Layout; never infer that plan from this disk."""
    require(type(expected) is Layout, 'missing independently approved geometry and GUIDs')
    report = inspect(capture)
    require(report == expected, 'GPT does not match expected disk GUID and complete partition layout')
    return report
