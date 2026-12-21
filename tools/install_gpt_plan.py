"""Deterministic first-install GPT plan for the 1 TB Denali NVMe.

Builds a synthetic GPT image under build/ and verifies it with the read-only
install_gpt contract. This is a plan, not a disk write: no device, no ESP,
no APFS content. The GUIDs are fixed UUID5 values so the plan is reviewable.
"""
import argparse
import os
import struct
import uuid
import zlib
from pathlib import Path

import install_gpt
from r0 import require
from sources import ROOT

SECTOR = install_gpt.SECTOR
ALIGN = install_gpt.ALIGN
TABLE_SECTORS = install_gpt.TABLE_SECTORS
HEADER = install_gpt.HEADER
PART = install_gpt.PART

DISK_SECTORS = 1953525168  # 999,999,999,936 bytes, 512 B sectors
DENALI_SECTORS = 2_000_409_264  # observed internal NVMe geometry, not live identity
ESP_SECTORS = 1024 * ALIGN  # 1 GiB
NS = uuid.UUID('6ba7b814-9dad-11d1-80b4-00c04fd430c8')  # NAMESPACE_DNS

OUT = ROOT/'build/install-gpt-plan/Denali1TB.img'


def guid(name):
    return uuid.uuid5(NS, 'surface.darwin/denali/' + name).bytes_le


def plan(disk_sectors=DISK_SECTORS):
    require(disk_sectors >= 2*ALIGN, 'disk too small')
    first_usable = (2 + TABLE_SECTORS + ALIGN - 1)//ALIGN*ALIGN
    last_usable = (disk_sectors - 1 - TABLE_SECTORS)//ALIGN*ALIGN - 1
    esp_first = first_usable
    esp_last = esp_first + ESP_SECTORS - 1
    apfs_first = (esp_last + 1 + ALIGN - 1)//ALIGN*ALIGN
    require(apfs_first <= last_usable and apfs_first + 32768*ALIGN - 1 <= last_usable, 'container below planning floor')
    return install_gpt.Layout(disk_sectors, guid('disk'), first_usable, last_usable, (
        install_gpt.Partition(1, install_gpt.ESP_TYPE, guid('esp'), esp_first, esp_last, 'EFI'),
        install_gpt.Partition(2, install_gpt.APFS_TYPE, guid('apfs'), apfs_first, last_usable, 'Darwin')))


def header(backup, layout):
    last = layout.disk_sectors - 1
    if backup:
        here, other, lba = last, 1, last - TABLE_SECTORS
    else:
        here, other, lba = 1, last, 2
    table = b''.join(entry(p) for p in layout.partitions).ljust(install_gpt.TABLE_BYTES, b'\0')
    raw = HEADER.pack(b'EFI PART', 0x10000, HEADER.size, 0, 0, here, other, layout.first_usable, layout.last_usable,
                      layout.disk_guid, lba, install_gpt.COUNT, install_gpt.ENTRY, install_gpt.crc(table))
    return raw[:16] + struct.pack('<I', install_gpt.crc(raw[:16] + bytes(4) + raw[20:HEADER.size])) + raw[20:HEADER.size], table


def entry(p):
    name = p.label.encode('utf-16-le') + b'\0'
    return PART.pack(p.type_guid, p.guid, p.first, p.last, 0, name.ljust(72, b'\0'))


def write_image(path, layout):
    require(path.resolve() == path and not path.exists(), 'exclusive GPT plan image')
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with open(path, 'xb') as f:
        os.fchmod(f.fileno(), 0o400)
        f.truncate(layout.disk_sectors*SECTOR)
        # Protective MBR: one 0xEE partition spanning the whole disk.
        mbr = bytearray(SECTOR)
        mbr[446:462] = bytes([0, 0, 2, 0, 0xEE, 0xFF, 0xFF, 0xFF]) + struct.pack('<II', 1, min(layout.disk_sectors-1, 0xFFFFFFFF))
        mbr[510:512] = b'\x55\xaa'
        f.seek(0)
        f.write(bytes(mbr))
        primary, table = header(False, layout)
        backup, _ = header(True, layout)
        f.seek(SECTOR)
        f.write(primary)
        f.seek(2*SECTOR)
        f.write(table)
        f.seek((layout.disk_sectors - 1 - TABLE_SECTORS)*SECTOR)
        f.write(table)
        f.seek((layout.disk_sectors - 1)*SECTOR)
        f.write(backup)
        f.flush()
        os.fsync(f.fileno())
    return install_gpt.match(install_gpt.capture_image(path), layout)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--prepare', action='store_true', help='write the fixed local GPT plan image once')
    parser.add_argument('--denali-geometry', action='store_true', help='offline sparse image using the observed sector count')
    args = parser.parse_args()
    require(os.geteuid() != 0, 'non-root local plan only')
    layout = plan(DENALI_SECTORS) if args.denali_geometry else plan()
    path = OUT.with_name('DenaliObservedGeometry.img') if args.denali_geometry else OUT
    if args.prepare:
        write_image(path, layout)
    else:
        install_gpt.match(install_gpt.capture_image(path), layout)
    print(f'GPT plan matches: disk={layout.disk_sectors} sectors, ESP {layout.partitions[0].first}..{layout.partitions[0].last}, '
          f'Darwin {layout.partitions[1].first}..{layout.partitions[1].last}')


if __name__ == '__main__':
    main()
