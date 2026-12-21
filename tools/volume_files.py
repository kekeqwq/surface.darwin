"""Stream type-13 file-info checks for the two fixed cryptex catalogs; never mount or write file contents.

In these images each hash covers up to four logical pages. Like XNU bsd/kern/decmpfs.c,
verify *after* decompression and zero extension, not the resource fork's stored bytes.
"""
import ctypes
import hashlib
import struct
from collections import Counter
from itertools import pairwise

from r0 import require

PAGE = 4096
GROUP = 4*PAGE
CHUNK = 64*1024
DECMP = b'com.apple.decmpfs'
FORK = b'com.apple.ResourceFork'
CACHE = 'dyld_shared_cache_arm64e'


def page_size(size):
    return (size+PAGE-1) & -PAGE


def decoder():
    """Use the system compression.h buffer interface (macOS 12+) with room to detect truncation."""
    decode = ctypes.CDLL('/usr/lib/libcompression.dylib').compression_decode_buffer
    decode.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_int]
    decode.restype = ctypes.c_size_t
    scratch = ctypes.create_string_buffer(CHUNK+1)
    def lzbitmap(data, size):
        require(0 < size <= CHUNK and data.startswith(b'ZBM\x09') and len(data) <= CHUNK+1, 'unexpected LZBITMAP chunk')
        n = decode(scratch, len(scratch), data, len(data), None, 0x702)  # COMPRESSION_LZBITMAP
        require(n == size, 'wrong decompressed length')
        return scratch.raw[:n]
    return lzbitmap


def extent_index(rows, count):
    runs, ends = {}, {}
    for (stream, start), data in rows.items():
        length, block = struct.unpack('<QQ', data)
        require(stream and start == ends.get(stream, 0) and not length % PAGE and
                0 < length <= PAGE*count and 0 < block <= count-length//PAGE, 'unsupported or out-of-range file extent')
        ends[stream] = start+length
        runs.setdefault(stream, []).append((block, length//PAGE))
    return runs, ends


def chunks(read, runs, length, size, decompress, totals=None, *, lzvn=False):
    """Forward-only logical fork reader. No full-file or whole-extent buffer, including for dyld."""
    pages = (i for start, count in runs for i in range(start, start+count))
    buffer = bytearray()
    consumed = 0
    def take(n):
        nonlocal consumed
        require(0 < n <= 2*CHUNK and consumed+n <= length, 'resource or data stream bounds')
        while len(buffer) < n:
            i = next(pages, None)
            require(i is not None, 'short extent chain')
            data = read(i)
            require(len(data) == PAGE, 'short file block')
            buffer.extend(data)
        result = bytes(buffer[:n])
        del buffer[:n]
        consumed += n
        return result
    require(0 < size <= 2**31 and 0 < length <= 2**31, 'logical file size')
    if decompress is None:
        require(size == length, 'plain stream length mismatch')
        while consumed < size:
            yield take(min(size-consumed, CHUNK))
    else:
        count = (size+CHUNK-1)//CHUNK
        offsets = struct.unpack(f'<{count+1}I', take(4*(count+1)))
        require(offsets[0] == consumed and offsets[-1] == length, 'resource fork index boundaries')
        for i, (lo, hi) in enumerate(pairwise(offsets)):
            require(consumed == lo and 0 < hi-lo <= CHUNK+1, 'compressed chunk span')
            n = min(size-CHUNK*i, CHUNK)
            chunk = take(hi-lo)
            literal = chunk[0] == (0x06 if lzvn else 0xff)  # decmpfs types 8 and 14, respectively
            if literal:
                require(len(chunk) == n+1, 'literal resource chunk size')
                data = chunk[1:]
            else:
                data = decompress(chunk, n)
            require(len(data) == n, 'decompression underflow or overflow')
            if totals is not None:
                totals['literal_chunks' if literal else 'lzvn_chunks' if lzvn else 'lzbitmap_chunks'] += 1
            yield data
    require(consumed == length and next(pages, None) is None and not any(buffer), 'trailing file pages or nonzero slack')


def file_hash(hashes, stream, key, value):
    require(len(key) == 16 and key[15] == 1 and len(value) == 35 and value[2] == 32 and
            1 <= struct.unpack_from('<H', value)[0] <= 4, 'unexpected file hash record')
    offset = int.from_bytes(key[8:15], 'little')
    records = hashes.setdefault(stream, bytearray())
    require(offset == (len(records)//33)*GROUP and (not records or records[-33] == 4), 'noncontiguous file hash')
    records.append(value[0])
    records.extend(value[3:])


def compare(parts, records, size):
    """Verify every complete record, with no uncovered suffix and no implicit extra hash."""
    require(0 < size <= 2**31 and len(records) == 33*((size+GROUP-1)//GROUP), 'incomplete file hash coverage')
    offset = record = 0
    first = None
    for part in parts:
        require(len(part) == min(CHUNK, size-offset) and part, 'wrong logical chunk length')
        if first is None:
            first = part[:32]
        for at in range(0, len(part), GROUP):
            chunk = part[at:at+GROUP]
            padded = page_size(len(chunk))
            require(records[record]*PAGE == padded and hashlib.sha256(chunk.ljust(padded, b'\0')).digest() ==
                    records[record+1:record+33], 'logical file hash mismatch')
            record += 33
        offset += len(part)
    require(offset == size and record == len(records), 'logical file truncated')
    return first


def attribute(attrs, inode, key, value, *, extra=()):
    require(len(key) >= 12 and key[-1] == 0 and b'\0' not in key[10:-1] and
            int.from_bytes(key[8:10], 'little') == len(key)-10 and len(value) >= 4 and
            int.from_bytes(value[2:4], 'little') == len(value)-4, 'invalid catalog xattr')
    name = key[10:-1]
    row = attrs.setdefault(inode, {})
    require(name not in row and name in (DECMP, FORK, b'com.apple.fs.symlink', b'com.apple.rootless', *extra), 'unexpected xattr')
    row[name] = value


def file_info(raw, attrs, *, os_volume=False):
    """Return storage kind, data stream ID, stored bytes, allocated bytes and logical size."""
    private, = struct.unpack_from('<Q', raw, 8)
    unc, n, used = struct.unpack_from('<QHH', raw, 84)
    name_span = (int.from_bytes(raw[98:100], 'little')+7) & -8
    require(private and len(raw) == 96+4*n+used and name_span and raw[96] == 4, 'regular file xfields')
    if n == 2:
        require(DECMP not in attrs and FORK not in attrs and used == name_span+40 and raw[100] == 8 and
                raw[102:104] == b'\x28\0', 'unexpected inode data stream')
        length, allocation = struct.unpack_from('<QQ', raw, 104+name_span)
        return 'plain', private, length, allocation, length
    meta, resource = attrs.get(DECMP, b''), attrs.get(FORK, b'')
    require(n == 1 and used == name_span and len(meta) >= 20 and meta[:2] == b'\x02\0' and meta[4:8] == b'fpmc' and
            unc == int.from_bytes(meta[12:20], 'little'), 'expected a decmpfs record')
    kind = int.from_bytes(meta[8:12], 'little')
    if kind == 9:
        require(not resource and len(meta) == 21+unc and meta[20] == 0xcc, 'inline decmpfs payload')
        return 'inline', None, unc, 0, unc
    require(kind == (8 if os_volume else 14) and len(meta) == 20 and len(resource) == 52 and
            resource[:4] == struct.pack('<HH', 1, 48),
            'unsupported compressed regular file')
    stream, length, allocation = struct.unpack_from('<QQQ', resource, 4)
    return ('lzvn' if os_volume else 'lzbitmap'), stream, length, allocation, unc


class Contents:
    """Small bounded index. Keep only the compact hash records, never decompressed files."""
    def __init__(self):
        self.inodes = {}
        self.attrs = {}
        self.hashes = {}

    def add(self, kind, ident, key, value):
        if kind == 3:
            require(ident not in self.inodes and len(key) == 8 and len(value) >= 100, 'inode record')
            self.inodes[ident] = value
        elif kind == 4:
            attribute(self.attrs, ident, key, value)
        elif kind == 13:
            file_hash(self.hashes, ident, key, value)
        else:
            require(kind in (5, 6, 9, 12), 'unsupported catalog record type')

    def verify(self, read, extents, count, directories, sample, cache):
        runs, allocation = extent_index(extents, count)
        require(self.attrs.keys() <= self.inodes.keys() and self.hashes.keys() == runs.keys(), 'unbound xattr or file hash')
        types = {i: (v[81] >> 4) for i, v in self.inodes.items()}
        require(types.get(2) == 4 and all(types.get(child) == kind for child, kind in directories.values()), 'directory target')
        lzbitmap = decoder()
        checked, totals, counts = set(), Counter(), Counter()
        cases = {}
        for inode, raw in self.inodes.items():
            attrs = self.attrs.get(inode, {})
            if types[inode] != 8:
                require(types[inode] in (4, 10) and not {FORK, DECMP}.intersection(attrs), 'unsupported nonregular inode')
                continue
            kind, stream, stored, allocated, size = file_info(raw, attrs)
            counts[kind] += 1
            if kind == 'inline':
                continue  # no FEXT/file-info, bytes already covered by the authenticated catalog node
            require(stream not in checked and allocated == page_size(stored) == allocation.get(stream), 'data stream allocation')
            checked.add(stream)
            parts = chunks(read, runs[stream], stored, size, lzbitmap if kind == 'lzbitmap' else None, totals)
            records = self.hashes[stream]
            first = compare(parts, records, size)
            totals['logical_bytes'] += size
            totals['hashed_bytes'] += page_size(size)
            totals['hashes'] += len(records)//33
            if inode == sample:
                require(first.startswith((b'bplist00', b'<?xml ve')), 'Info.plist file header')
                cases.update(plist_bytes=size)
            if inode == cache:
                require(first[:16].rstrip(b'\0 ') == b'dyld_v1  arm64e', 'arm64e shared cache file header')
                cases.update(shared_cache_main_bytes=size)
        require(checked == runs.keys() and 'plist_bytes' in cases and (cache is None or 'shared_cache_main_bytes' in cases),
                'incomplete stream coverage or missing file check')
        return {'regular_inodes': sum(counts.values()), 'storage': dict(counts), 'streams': len(checked), **cases, **totals}
