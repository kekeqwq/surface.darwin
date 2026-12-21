"""Assemble the staged DenaliShadow tree into a single FAT32 ESP image file.

Thin wrapper over tools/esp_image.py. The image is written only under build/,
never to a device. Verification reads the image back through tools/esp_fat.py
and compares every file byte-for-byte with the staged tree. The image is a
return-only diagnostic; it is not the P2 probe, not an installer, and not
endorsed for hardware until a human mounts it.
"""
import os
from pathlib import Path

import esp_image
from r0 import require
from sources import ROOT

SECTORS = esp_image.SECTORS
OUT = ROOT/'build/denali-shadow-usb/DenaliShadowESP.img'
TREE = ROOT/'build/denali-shadow-staged/private-tree'

assign_names = esp_image.assign_names
build = esp_image.build
verify = esp_image.verify


def main():
    require(not OUT.exists(), 'exclusive image output')
    files = {str(p.relative_to(TREE)): p.read_bytes() for p in sorted(TREE.rglob('*')) if p.is_file()}
    require(files, 'empty staged tree')
    names = assign_names(files)
    image = build(files, names)
    verify(image, files, names)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_bytes(image)
    print(f'wrote {OUT} {len(image)} bytes, {len(files)} files verified via esp_fat readback')


if __name__ == '__main__':
    main()
