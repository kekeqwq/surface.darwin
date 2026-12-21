"""Package only the pinned Denali P2 EFI for a dedicated removable FAT32 volume.

An archive of files, not a disk image or installer. Never touches any mounted ESP,
block device, EFI variables or existing output. An operator must select the medium.
"""
import argparse
import hashlib
import io
import os
import stat
import zipfile

import lease
from r0 import require, sha
from sources import ROOT

INPUT = ROOT/'build/p2-manual/DenaliP2.efi'
OUTPUT = ROOT/'build/p2-usb/P2-DENALI-USB.zip'
EFI_NAME = 'EFI/BOOT/BOOTAA64.EFI'
DENALI = 'c67ef89b91e65b4e015e541f8e521dd2f41f5fdc9f2b0658916092987ecbf0bb'
BUILD = ROOT/'evidence/pci-entry-build.json'
BUILD_SHA = '055b607e2b0b4f2c4e37982c2932e5e6aff62a08052d0a2113f9ea436fca2765'


def archive(denali):
    require(type(denali) is bytes and len(denali) == 5120 and hashlib.sha256(denali).hexdigest() == DENALI,
            'not the exact Denali PE; do not substitute the TCG control')
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'x', compression=zipfile.ZIP_STORED, allowZip64=False) as package:
        item = zipfile.ZipInfo(EFI_NAME, (2024, 1, 1, 0, 0, 0))
        item.create_system = 3
        item.external_attr = (stat.S_IFREG | 0o444) << 16
        package.writestr(item, denali)
    return buf.getvalue()


def verify(data, denali):
    require(type(data) is bytes and 0 < len(data) <= 8192, 'unexpected USB archive length')
    with zipfile.ZipFile(io.BytesIO(data)) as package:
        entries = package.infolist()
        require(len(entries) == 1 and entries[0].filename == EFI_NAME and entries[0].file_size == 5120 and
                entries[0].compress_type == zipfile.ZIP_STORED and stat.S_ISREG(entries[0].external_attr >> 16) and
                not entries[0].flag_bits and not package.comment and package.read(EFI_NAME) == denali,
                'archive must contain only the byte-exact EFI fallback path')
    require(data == archive(denali), 'USB archive differs from deterministic package')


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--prepare', action='store_true', help='create the fixed local payload archive once')
    args = parser.parse_args()
    require(os.geteuid() != 0 and INPUT.resolve() == INPUT and OUTPUT.resolve() == OUTPUT and sha(BUILD) == BUILD_SHA,
            'source identity or fixed local path rejected')
    os.umask(0o077)
    denali = lease.checked(INPUT, 5120)
    data = archive(denali)
    if args.prepare:
        OUTPUT.parent.mkdir(mode=0o700)
        lease.store(OUTPUT, data)
    verify(lease.checked(OUTPUT, 8192), denali)
    print(f'{sha(OUTPUT)}  {OUTPUT.relative_to(ROOT)}')


if __name__ == '__main__':
    main()
