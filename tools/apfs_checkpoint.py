"""Read-only APFS current-checkpoint consistency for bounded 4 KiB containers.

Accepts only a linear descriptor/data ring and the current complete checkpoint named
by block 0. No recovery search, OMAP lookup, mount, volume identification or seal check.
"""
import os
import stat
import struct
from dataclasses import dataclass

from apfs import checksum
from r0 import require

PAGE = 4096
HEADER = struct.Struct('<QQII')
NXSB = 0x80000001
CPM = 0x4000000c
OMAP = 0x4000000b
BLOCK_LIMIT = (1 << 63)//PAGE


@dataclass(frozen=True)
class Nx:
    xid: int
    identity: bytes
    descriptors: tuple
    data: tuple
    spaceman: int
    omap: int
    reaper: int
    fs_oids: tuple


def header(page):
    require(type(page) is bytes and len(page) == PAGE and checksum(page) == page[:8], 'invalid APFS object checksum')
    return HEADER.unpack_from(page, 8)


def inside(block, region):
    base, length, *_ = region
    return base <= block < base+length


def active(ring):
    base, capacity, start, count = ring
    return [base+(start+i)%capacity for i in range(count)]


def parse_nx(page, size):
    oid, xid, type_, subtype = header(page)
    require((oid, type_, subtype) == (1, NXSB, 0) and xid > 0 and page[32:36] == b'NXSB' and
            struct.unpack_from('<IQ', page, 36) == (PAGE, size), 'NXSB identity or partition geometry')
    identity = page[72:88]
    require(any(identity), 'zero APFS container UUID')
    dcap, ccap, dbase, cbase, dnext, cnext, di, dn, ci, cn = struct.unpack_from('<IIQQ6I', page, 104)
    for base, cap, index, length, next_ in ((dbase, dcap, di, dn, dnext), (cbase, ccap, ci, cn, cnext)):
        require(0 < base < size and 0 < cap <= min(size-base, 65536) and
                0 <= index < cap and 0 < length <= min(cap, 256) and (index+length)%cap == next_, 'APFS ring geometry')
    require(dn >= 2 and (dbase+dcap <= cbase or cbase+ccap <= dbase), 'overlapping rings or no checkpoint map')
    spaceman, omap, reaper, _, slots = struct.unpack_from('<QQQII', page, 152)
    require(0 < slots <= 100 and 0 < spaceman != reaper and reaper > 0 and 0 < omap < size, 'APFS checkpoint object pointers')
    array = struct.unpack_from('<100Q', page, 184)
    fs_oids = tuple(n for n in array[:slots] if n)
    require(fs_oids and len(set(fs_oids)) == len(fs_oids) and not any(array[slots:]), 'invalid APFS volume OID slots')
    return Nx(xid, identity, (dbase, dcap, di, dn), (cbase, ccap, ci, cn), spaceman, omap, reaper, fs_oids)


def checkpoint(read, blocks):
    require(type(blocks) is int and 0 < blocks < BLOCK_LIMIT, 'APFS partition block count')
    nx = parse_nx(read(0), blocks)
    return checkpoint_objects(read, blocks, nx)


def checkpoint_objects(read, blocks, nx):
    """Check a parsed NXSB's own object graph; never choose a checkpoint here."""
    descriptors = active(nx.descriptors)
    require(parse_nx(read(descriptors[-1]), blocks) == nx, 'checkpoint NXSB differs from supplied NXSB')
    allowed = set(active(nx.data))
    seen = {}
    used = set()
    for i, address in enumerate(descriptors[:-1]):
        page = read(address)
        require(header(page) == (address, nx.xid, CPM, 0), 'checkpoint descriptor header does not match its physical block and XID')
        flags, num = struct.unpack_from('<II', page, 32)
        require(flags == (i == len(descriptors)-2) and 0 < num <= (PAGE-40)//40, 'checkpoint map count or final marker')
        for kind, sub, size, pad, fs, oid, addr in struct.iter_unpack('<IIIIQQQ', page[40:40+40*num]):
            require(kind >> 30 == 2 and size == PAGE and not pad and not fs and oid and addr in allowed and
                    addr not in used and oid not in seen, 'invalid or aliased container checkpoint mapping')
            require(header(read(addr)) == (oid, nx.xid, kind, sub), 'checkpoint mapped object does not match its descriptor')
            used.add(addr)
            seen[oid] = (kind, sub)
    require(used == allowed and seen.get(nx.spaceman) == (0x80000005, 0) and seen.get(nx.reaper) == (0x80000011, 0),
            'missing checkpoint data blocks or required objects')
    require(not inside(nx.omap, nx.descriptors) and not inside(nx.omap, nx.data), 'container OMAP overlaps checkpoint rings')
    oid, xid, kind, sub = header(read(nx.omap))
    require(oid == nx.omap and 0 < xid <= nx.xid and (kind, sub) == (OMAP, 0), 'invalid container OMAP header')
    return nx, {'block_bytes': PAGE, 'blocks': blocks, 'descriptor_blocks': len(descriptors), 'mapped_blocks': len(used),
                'volume_oid_count': len(nx.fs_oids), 'xid': nx.xid, 'authorization_verified': False}


def inspect(read, blocks):
    return checkpoint(read, blocks)[1]


def image(path, audit=inspect):
    """Only pre-existing offline regular files, with no writes or disk attachment."""
    before = os.lstat(path)
    require(stat.S_ISREG(before.st_mode), 'APFS source is not an offline regular file')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        def fingerprint(s):
            return (s.st_dev, s.st_ino, s.st_mode, s.st_size, s.st_mtime_ns, s.st_ctime_ns)

        opened = os.fstat(fd)
        require(fingerprint(opened) == fingerprint(before) and not opened.st_size % PAGE, 'APFS image identity or size changed')
        blocks = opened.st_size//PAGE

        def read(addr):
            require(0 <= addr < blocks, 'APFS block read outside image')
            return os.pread(fd, PAGE, addr*PAGE)

        result = audit(read, blocks)
        require(fingerprint(opened) == fingerprint(os.fstat(fd)) == fingerprint(os.lstat(path)), 'APFS image changed during audit')
        return result
    finally:
        os.close(fd)
