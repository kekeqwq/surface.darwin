"""Bounded FAT32 reader for the candidate ESP's exact short-name EFI path.

The caller supplies an immutable snapshot reader relative to the independently verified
ESP. No device I/O, repair, writes, FAT namespace emulation, or boot authorization.
"""
import hashlib
import struct
from dataclasses import dataclass

from r0 import require

PAGE = 512
FILENAME = r'\EFI\DENALI\UNIXNU.EFI'
PATH = tuple((name.ljust(8)+ext.ljust(3)).encode('ascii')
             for name, _, ext in (part.partition('.') for part in FILENAME[1:].split('\\')))
MAX_BYTES = 8 << 20
EOC = 0x0ffffff8


@dataclass(frozen=True)
class Object:
    cluster: int
    length: int
    directory: bool


class Fat:
    def __init__(self, read, sectors):
        require(type(sectors) is int and 65525 < sectors <= 0xffffffff and callable(read), 'ESP sector geometry')
        self.reader = read
        self.sectors = sectors
        b = self.read(0, 1)
        require(b[510:] == b'\x55\xaa' and b[0] in (0xeb, 0xe9), 'invalid FAT boot record')
        size, spc, reserved, copies, root_size, small, media, small_fat = struct.unpack_from('<HBHBHHBH', b, 11)
        total, stride, flags, version, root, info, backup = struct.unpack_from('<IIHHIHH', b, 32)
        require(size == PAGE and spc in (1, 2, 4, 8, 16, 32, 64) and reserved >= 8 and copies == 2 and
                not (root_size or small or small_fat or flags or version) and media == 0xf8 and
                total == sectors and 0 < stride and 0 < info < reserved and 0 < backup < reserved and backup != info,
                'unsupported FAT32 ESP BPB')
        self.data = reserved+copies*stride
        require(self.data < total, 'FATs fill or exceed the partition')
        count = (total-self.data)//spc
        require(65525 <= count and count+1 < 0x0ffffff0 and count+2 <= stride*(PAGE//4), 'FAT32 cluster coverage')
        require(self.read(backup, 1) == b, 'backup FAT32 boot record differs')
        self.top, self.spc, self.reserved, self.stride = count+1, spc, reserved, stride
        self.root = self.cluster(root)
        self.cached = {}
        self.used = set()

    def read(self, lba, count):
        require(0 <= lba < self.sectors and 0 < count <= min(64, self.sectors-lba), 'FAT read outside ESP')
        result = self.reader(lba, count)
        require(type(result) is bytes and len(result) == count*PAGE, 'short FAT read')
        return result

    def cluster(self, value):
        require(2 <= value <= self.top, 'unallocated, reserved or out-of-range FAT cluster')
        return value

    def next(self, num):
        offset, pos = divmod(num*4, PAGE)
        if offset not in self.cached:
            a = self.read(self.reserved+offset, 1)
            b = self.read(self.reserved+self.stride+offset, 1)
            require(a == b, 'mirrored FAT entries differ')
            self.cached[offset] = a
        return struct.unpack_from('<I', self.cached[offset], pos)[0] & 0x0fffffff

    def chain(self, obj):
        num = obj.cluster
        cluster_bytes = PAGE*self.spc
        limit = 16 if obj.directory else (obj.length+cluster_bytes-1)//cluster_bytes
        for idx in range(limit):
            self.cluster(num)
            require(num not in self.used, 'loop or cross-linked boot path clusters')
            self.used.add(num)
            successor = self.next(num)
            yield self.read(self.data+(num-2)*self.spc, self.spc)
            if successor >= EOC:
                require(obj.directory or idx+1 == limit, 'short FAT file chain')
                return
            num = successor
        raise ValueError('overlong boot file or directory chain')

    def lookup(self, directory, name):
        found = None
        end = False
        for data in self.chain(directory):
            for i in range(0, len(data), 32):
                raw = data[i:i+32]
                first, kind = raw[0], raw[11]
                if not first or end:
                    end = True
                    continue
                if first == 0xe5:
                    continue
                # An LFN on a different short name could alias the fixed path through UEFI.
                require(kind != 0x0f, 'LFN not permitted in candidate boot directories')
                if raw[:11].upper() == name:
                    require(raw[:11] == name and found is None and not kind & 0xc8 and not raw[12],
                            'ambiguous or aliased ESP short name')
                    hi, = struct.unpack_from('<H', raw, 20)
                    lo, length = struct.unpack_from('<HI', raw, 26)
                    found = Object(self.cluster((hi << 16) | lo), length, bool(kind & 0x10))
        require(found is not None, 'required EFI path component missing')
        return found


def loader(read, sectors, expected_sha256):
    """Read and hash the exact fixed-path loader; no filename search or fallback."""
    fat = Fat(read, sectors)
    entry = Object(fat.root, 0, True)
    for name in PATH:
        require(entry.directory and entry.length == 0, 'intermediate ESP component is not a directory')
        entry = fat.lookup(entry, name)
    require(not entry.directory and 0 < entry.length <= MAX_BYTES, 'ESP loader size or file type')
    result = b''.join(fat.chain(entry))[:entry.length]
    require(hashlib.sha256(result).hexdigest() == expected_sha256, 'ESP loader digest mismatch')
    return result
