"""Conservative host check for a future Denali EFI/XNU memory handoff capture.

No EFI execution, media, firmware services or staging. Inputs are observations, not commands
or attestations supplied by the observer. Passing the checks does not authorize a hardware boot:
actual firmware maps, allocation, EBS, outstanding DMA and the recorded XNU-side receipt must
all be proved independently. This contract is intentionally stricter than the TCG span oracle.
"""
import struct
from dataclasses import dataclass
from itertools import pairwise

from r0 import require

PAGE = 4096
BLOCK = 2 << 20
OFFSET = 0x4000
SIZE = 6 << 30
BANK = 0x880000000
END = 0xc00000000
RESERVE = SIZE//64
MAX = (1 << 64)-1
WB = 8
CONVENTIONAL = 7
LOADER_CODE = 1
SLOTS = 64


def aligned(start, length):
    require(type(start) is int and type(length) is int and 0 <= start <= MAX and 0 < length <= MAX-start and
            not (start|length) % PAGE, 'non-page interval or physical address overflow')
    return start, start+length


@dataclass(frozen=True)
class Descriptor:
    start: int
    end: int
    kind: int
    attributes: int

    def writable_wb(self):
        # Other cache capabilities can coexist with WB. Reject every protection or runtime flag.
        return bool(self.attributes & WB) and not (self.attributes & ~0x1f)


@dataclass(frozen=True)
class Snapshot:
    key: int
    stride: int
    version: int
    buffer: bytes

    def entries(self):
        require(type(self.version) is int and self.version == 1 and type(self.stride) is int and
                40 <= self.stride <= 128 and not self.stride % 8 and type(self.key) is int and 0 < self.key <= MAX and
                type(self.buffer) is bytes and 0 < len(self.buffer) <= 128 << 10 and not len(self.buffer)%self.stride,
                'malformed EFI map envelope')
        ranges = []
        for pos in range(0, len(self.buffer), self.stride):
            kind, start, virt, count, attributes = struct.unpack_from('<I4xQQQQ', self.buffer, pos)
            a, end = aligned(start, count*PAGE)
            require(kind <= 15 and not virt, 'unexpected EFI type or pre-EBS virtual address')
            ranges.append(Descriptor(a, end, kind, attributes))
        ranges.sort(key=lambda r: r.start)
        require(all(a.end <= b.start for a, b in pairwise(ranges)), 'overlapping EFI descriptors')
        return ranges


@dataclass(frozen=True)
class Allocation:
    request: int
    returned: int
    bytes: int
    status: int
    top_of_kernel_data: int

    def check(self):
        require(type(self.status) is int and self.status == 0 and type(self.returned) is int and
                self.returned == self.request, 'AllocateAddress did not return the requested range')
        base, head_end = aligned(self.request, self.bytes)
        require(BANK <= base and base+SIZE <= END and base % BLOCK == OFFSET and
                type(self.top_of_kernel_data) is int and not self.top_of_kernel_data % 16384 and
                base < self.top_of_kernel_data and self.top_of_kernel_data+RESERVE == head_end < base+SIZE,
                'Denali high-bank window, fileset alignment or bootstrap reserve')
        return base, head_end


@dataclass(frozen=True)
class Gop:
    base: int
    size: int
    width: int
    height: int
    stride_pixels: int
    format: int

    def region(self):
        require(all(type(x) is int for x in (self.base, self.size, self.width, self.height, self.stride_pixels, self.format)) and
                self.format == 1 and 0 < self.base < MAX and not self.base % 4 and
                0 < self.width <= self.stride_pixels <= 32768 and 0 < self.height <= 32768 and
                4*self.stride_pixels*self.height <= self.size <= MAX-self.base, 'invalid complete BGRX GOP aperture')
        lo = self.base & -PAGE
        end = (self.base+self.size+PAGE-1) & -PAGE
        return aligned(lo, end-lo)


def bounds_of_table(raw, head_end, limit):
    require(type(raw) is bytes and len(raw) == 16*SLOTS, 'unexpected exclusion table size')
    result = []
    padding = False
    for a, n in struct.iter_unpack('<QQ', raw):
        if (a, n) == (0, 0):
            padding = True
            continue
        lo, end = aligned(a, n)
        require(not padding and head_end <= lo < end <= limit and (not result or result[-1][1] < lo),
                'noncanonical, late or head-overlapping exclusion')
        result.append((lo, end))
    return result


def intersects(a, b):
    return a[0] < b[1] and b[0] < a[1]


def includes_tail(region, excluded, start, end):
    a, b = max(region[0], start), min(region[1], end)
    return a >= b or any(lo <= a < b <= hi for lo, hi in excluded)


def audit(before, final, claim, gop, protected, table, actual, *, ebs_key, ebs_status, outside_adopted):
    """Require the *reported* ADT table to cover all bytes that cannot become VM pages.

    Only conventional write-back memory may be usable outside the exactly allocated head.
    In particular, LoaderCode/Data from another image, Boot Services memory,
    physical holes, the whole GOP aperture and all supplied DMA keep-outs stay excluded. We
    never repair an observed table or infer that an empty keep-out list means quiescence.
    """
    require(type(before) is type(final) is Snapshot and type(claim) is Allocation and type(gop) is Gop,
            'missing typed memory map, head allocation or graphics aperture')
    base, head_end = claim.check()
    limit = base+SIZE
    a, z = before.entries(), final.entries()
    require(before.stride == final.stride and type(ebs_key) is int and before.key != final.key == ebs_key and
            type(ebs_status) is int and ebs_status == 0, 'must see the final map key used and a successful EBS return')
    require(any(d.start <= base < head_end <= d.end and d.kind == CONVENTIONAL and d.writable_wb() for d in a),
            'head was not wholly conventional WB in one selection descriptor')
    require(any((d.start, d.end, d.kind) == (base, head_end, LOADER_CODE) and d.writable_wb() for d in z),
            'final map does not identify the exact AllocateAddress head as WB LoaderCode')
    require(type(protected) is tuple and 0 < len(protected) <= 64 and
            all(type(r) is tuple and len(r) == 2 for r in protected), 'independent keep-out list missing or too long')
    keep = [gop.region(), *(aligned(lo, n) for lo, n in protected)]
    require(not any(intersects((base, head_end), r) for r in keep), 'GOP or other keep-out overlaps loader head')
    exclusions = bounds_of_table(table, head_end, limit)
    for region in keep:
        require(includes_tail(region, exclusions, head_end, limit), 'GOP or independent keep-out is usable')
    cursor = head_end
    for d in z:
        lo, hi = max(head_end, d.start), min(limit, d.end)
        if lo >= hi:
            continue
        require(includes_tail((cursor, lo), exclusions, head_end, limit), 'undocumented physical gap is usable')
        if d.kind != CONVENTIONAL or not d.writable_wb():
            require(includes_tail((lo, hi), exclusions, head_end, limit), 'non-owned or non-WB tail is usable')
        cursor = hi
    require(includes_tail((cursor, limit), exclusions, head_end, limit), 'undocumented window end is usable')
    removed = sum(hi-lo for lo, hi in exclusions)
    require(type(actual) is int and actual == SIZE-removed and actual > claim.bytes and
            type(outside_adopted) is int and outside_adopted == 0, 'invalid usable total or outside pages were adopted')
    return {'window_bytes': SIZE, 'head_bytes': claim.bytes, 'excluded_bytes': removed, 'excluded_ranges': len(exclusions),
            'usable_bytes': actual, 'outside_pages': 0, 'hardware_authorized': False}
