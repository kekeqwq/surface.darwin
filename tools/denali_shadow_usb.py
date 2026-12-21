"""Assemble the staged DenaliShadow tree into a single FAT32 ESP image file.

The image is written only under build/, never to a device. Verification reads
the image back through tools/esp_fat.py and compares every file byte-for-byte
with the staged tree. The image is a return-only diagnostic; it is not the P2
probe, not an installer, and not endorsed for hardware until a human mounts it.
"""
import hashlib
import struct
from pathlib import Path

import esp_fat
from r0 import require
from sources import ROOT

SECTORS = 262144          # 128 MiB
SPC = 1
RESERVED = 32
FAT_SECTORS = 2048
ROOT_CLUSTER = 2
EOC = 0x0FFFFFFF
OUT = ROOT/'build/denali-shadow-usb/DenaliShadowESP.img'
TREE = ROOT/'build/denali-shadow-staged/private-tree'


def short_name(part):
    return (part.partition('.')[0][:8].upper().ljust(8) +
            part.partition('.')[2][:3].upper().ljust(3)).encode('ascii')


def assign_names(files):
    """Deterministic 8.3 short names; collisions get ~1, ~2 suffixes in the base."""
    names = {}
    used = set()
    for path in sorted(files):
        part = path.split('/')[-1]
        base, dot, ext = part.partition('.')
        stem = base[:8].upper()
        cand = stem
        n = 0
        while (cand, ext[:3].upper()) in used:
            n += 1
            cand = stem[:7 - len(str(n))] + '~' + str(n)
        used.add((cand, ext[:3].upper()))
        names[path] = (cand.ljust(8) + ext[:3].upper().ljust(3)).encode('ascii')
    return names


def entry(name, first, size, directory):
    raw = bytearray(32)
    raw[:11] = name.encode('ascii')
    raw[11] = 0x10 if directory else 0x20
    struct.pack_into('<H', raw, 20, first >> 16)
    struct.pack_into('<HI', raw, 26, first & 0xFFFF, size)
    return bytes(raw)


def build(files, names):
    """files: ordered dict of relative path -> bytes. Returns image bytes."""
    dirs = {}
    for path in files:
        parts = path.split('/')
        for i in range(1, len(parts)):
            dirs.setdefault('/'.join(parts[:i]), [])
    order = sorted(dirs, key=lambda d: (d.count('/'), d))
    clusters = []  # list of (path, [cluster data bytes]) in allocation order
    alloc = {}     # path -> first cluster
    next_cluster = ROOT_CLUSTER + 1

    def alloc_clusters(data):
        nonlocal next_cluster
        n = max(1, (len(data) + 511) // 512)
        first = next_cluster
        for i in range(n):
            clusters.append(data[i*512:(i+1)*512].ljust(512, b'\0'))
        next_cluster += n
        return first

    # Allocate file clusters first, then directory clusters (root last, fixed 2).
    for path in files:
        alloc[path] = alloc_clusters(files[path])
    dir_first = {}
    for d in order:
        dir_first[d] = next_cluster
        next_cluster += 1
    # Build directory contents.
    dir_data = {}
    for d in order:
        parent = d.rpartition('/')[0]
        items = []
        items.append(entry('.'.ljust(8) + '   ', dir_first[d], 0, True))
        items.append(entry('..'.ljust(8) + '   ', ROOT_CLUSTER if not parent else dir_first[parent], 0, True))
        for child in [c for c in order if c.rpartition('/')[0] == d]:
            items.append(entry(short_name(child.split('/')[-1]).decode(), dir_first[child], 0, True))
        for path in sorted(files):
            if path.rpartition('/')[0] == d:
                items.append(entry(names[path].decode(), alloc[path], len(files[path]), False))
        dir_data[d] = b''.join(items).ljust(512, b'\0')
    # Root directory entries.
    root_items = []
    for d in order:
        if '/' not in d:
            root_items.append(entry(short_name(d).decode(), dir_first[d], 0, True))
    for path in sorted(files):
        if '/' not in path:
            root_items.append(entry(names[path].decode(), alloc[path], len(files[path]), False))
    root_data = b''.join(root_items).ljust(512, b'\0')

    data_sectors = RESERVED + 2*FAT_SECTORS
    image = bytearray(SECTORS*512)
    # FAT entries: cluster 0/1 reserved, then chains.
    fat = bytearray(FAT_SECTORS*512)
    fat[0:4] = struct.pack('<I', 0x0FFFFFF8)
    fat[4:8] = struct.pack('<I', 0x0FFFFFFF)
    # File chains.
    ci = ROOT_CLUSTER + 1
    for path in files:
        n = max(1, (len(files[path]) + 511) // 512)
        for j in range(n):
            fat[ci*4:ci*4+4] = struct.pack('<I', EOC if j == n-1 else ci+1)
            ci += 1
    for d in order:
        fat[dir_first[d]*4:dir_first[d]*4+4] = struct.pack('<I', EOC)
    fat[ROOT_CLUSTER*4:ROOT_CLUSTER*4+4] = struct.pack('<I', EOC)
    image[RESERVED*512:(RESERVED+2*FAT_SECTORS)*512] = fat*2
    # Data area.
    off = data_sectors*512 + 512  # cluster 3: cluster 2 is the root directory
    for data in clusters:
        image[off:off+512] = data
        off += 512
    for d in order:
        image[off:off+512] = dir_data[d]
        off += 512
    image[data_sectors*512:data_sectors*512+512] = root_data
    # BPB.
    b = bytearray(512)
    b[0:3] = b'\xeb\x3c\x90'
    b[3:11] = b'MSWIN4.1'
    struct.pack_into('<H', b, 11, 512)
    b[13] = SPC
    struct.pack_into('<H', b, 14, RESERVED)
    b[16] = 2
    struct.pack_into('<H', b, 17, 0)
    struct.pack_into('<H', b, 19, 0)
    b[21] = 0xF8
    struct.pack_into('<H', b, 22, 0)
    struct.pack_into('<I', b, 32, SECTORS)
    struct.pack_into('<I', b, 36, FAT_SECTORS)
    struct.pack_into('<H', b, 40, 0)
    struct.pack_into('<H', b, 42, 0)
    struct.pack_into('<I', b, 44, ROOT_CLUSTER)
    struct.pack_into('<H', b, 48, 1)
    struct.pack_into('<H', b, 50, 2)
    b[66] = 0x29
    struct.pack_into('<I', b, 67, 0x44454E41)
    b[71:82] = b'DENALI SHDW'
    b[82:90] = b'FAT32   '
    b[510:512] = b'\x55\xaa'
    image[0:512] = b
    image[1024:1536] = b
    # FSInfo sector.
    fs = bytearray(512)
    struct.pack_into('<I', fs, 0, 0x41615252)
    struct.pack_into('<I', fs, 484, 0x61417272)
    struct.pack_into('<II', fs, 488, 0x0000AA55, 0x0000AA55)
    image[1*512:2*512] = fs
    return bytes(image)


def verify(image, files, names):
    def read(lba, count):
        require(0 <= lba and lba + count <= SECTORS, 'image read outside bounds')
        return image[lba*512:(lba+count)*512]
    # Walk every staged file through a fresh Fat reader (its used-set is per path).
    for path in sorted(files):
        fat = esp_fat.Fat(read, SECTORS)
        parts = path.split('/')
        obj = esp_fat.Object(fat.root, 0, True)
        for part in parts:
            obj = fat.lookup(obj, names[path] if len(parts) == 1 or part == parts[-1] else short_name(part))
        data = b''.join(fat.chain(obj))[:obj.length]
        require(hashlib.sha256(data).hexdigest() == hashlib.sha256(files[path]).hexdigest(),
                f'FAT readback differs for {path}')
    return True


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
