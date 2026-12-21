"""Assemble the first-install ESP image: UniXNU + C2 kernel + trustcache + ADT.

Reads the pinned C2 fileset (kernel.macho + kernel.macho.trustcache, verified
against its verified.json) and the single-core ADT from the DenaliShadow
staged tree. Writes only build/esp-install/DenaliInstallESP.img (1 GiB FAT32),
verified by esp_fat readback. This is the ESP payload plan, not a mounted ESP,
not a Data root, and not proof of a boot.
"""
import hashlib
import json
import os
from pathlib import Path

import esp_image
from r0 import require
from sources import ROOT

C2 = Path(os.environ.get('DENALI_C2', os.path.expanduser('~/.cache/surface.darwin/work/denali-xsn4s0os/out/c2-fileset')))
TREE = ROOT/'build/denali-shadow-staged/private-tree'
OUT = ROOT/'build/esp-install/DenaliInstallESP.img'
SECTORS = 2097152  # 1 GiB
FAT_SECTORS = 32768

UNIXNU = 'EFI/BOOT/BOOTAA64.EFI'
ADT = 'EFI/UniXNU/Payloads/kernel.adt'
KERNEL = 'EFI/UniXNU/Payloads/kernel.macho'
TRUST = 'EFI/UniXNU/Payloads/kernel.macho.trustcache'

TOML = b'''version = 1
[boot]
timeout = -1
default = "denali"
[kits]
autoload = false
[[entry]]
id = "denali"
title = "Surface Pro 11 Denali - first install"
type = "xnu"
path = "Payloads/kernel.macho"
'''


def load():
    verified = json.loads((C2/'verified.json').read_text())
    kernel = (C2/'kernel.macho').read_bytes()
    trust = (C2/'kernel.macho.trustcache').read_bytes()
    require(hashlib.sha256(kernel).hexdigest() == verified['sha256'] and
            hashlib.sha256(trust).hexdigest() == verified['trust_sha256'],
            'C2 kernel or trustcache differs from verified.json')
    unixnu = (TREE/UNIXNU).read_bytes()
    adt = (TREE/'EFI/UniXNU/Payloads/inert-shadow.macho.adt').read_bytes()
    return {
        UNIXNU: unixnu,
        'EFI/UniXNU/unixnu.toml': TOML,
        ADT: adt,
        KERNEL: kernel,
        TRUST: trust,
    }


def main():
    require(os.geteuid() != 0, 'non-root local ESP build only')
    require(not OUT.exists(), 'exclusive ESP image output')
    files = load()
    names = esp_image.assign_names(files)
    image = esp_image.build(files, names, sectors=SECTORS, fat_sectors=FAT_SECTORS)
    esp_image.verify(image, files, names)
    OUT.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    OUT.write_bytes(image)
    print(f'wrote {OUT} {len(image)} bytes, {len(files)} files verified via esp_fat readback')


if __name__ == '__main__':
    main()
