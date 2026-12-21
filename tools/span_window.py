"""Independent interval and byte model for the fixed virt C2 handoff. Endpoints are exclusive."""
import struct
from dataclasses import dataclass
from itertools import pairwise

import adt
from r0 import require
from span_image import (
    APP,
    ARGS,
    BANK,
    BOOT,
    CASES,
    END,
    HEAD,
    LOADER,
    MIB,
    PA,
    PAGE,
    SIZE,
    TOP,
    TREE,
    TRUST,
    TRUST_SIZE,
    VA,
    VIDEO,
    digest,
    property_offset,
)

LIMIT = PA+SIZE
RUNTIME = 1 << 63
BLOCK = 2*MIB
TYPES = {1, 2, 7}  # LoaderCode, LoaderData, ConventionalMemory. Not boot services.
# Full ordered descriptor fields (no padding), in addition to the semantic checks below.
MAPS = {True: ('18b33ca26cb717ed4f7a9d278c3a7400d8d266c06b342d3dc47950c76ff8f1be',
               '6b8952a08abd148e813b601342cb64f5e754e109b551a625e9737d2e4eccccc2'),
        False: ('eca09152c506c9ed9f46376fe01e3b7303d94490195422c7e2966a09b5981080',
                '1f57028f2530f19bbf8832f325d040d0199c6f0489c59706e8985a53b4ec1bc7')}


def descriptors(fields):
    require(0 < len(fields) <= 5*682 and not len(fields) % 5, 'descriptor fields')
    ranges = []
    for pos in range(0, len(fields), 5):
        kind, base, virt, count, attr = fields[pos:pos+5]
        end = base+count*PAGE
        require(kind in {0, 1, 2, 3, 4, 5, 6, 7, 9, 11} and not virt and not base % PAGE and
                0 <= base < end < 1 << 64 and attr == (RUNTIME+1 if kind == 11 else RUNTIME+8 if kind in (5, 6) else 8),
                'descriptor type, attributes or geometry')
        ranges.append((base, end, kind))
    result = sorted(ranges)
    require(all(a[1] <= b[0] for a, b in pairwise(result)), 'overlapping descriptors')
    return result


def memory_map(fields, graphics, final, buf, capacity):
    regions = descriptors(fields)
    require(len(regions) > 2 and regions[:2] == [(0x4000000, 0x8000000, 11), (0x9010000, 0x9011000, 11)] and
            regions[2][0] == BANK and regions[-1][1] == END and all(k != 11 for _, _, k in regions[2:]) and
            all(a[1] == b[0] for a, b in pairwise(regions[2:])), 'virt RAM bank or MMIO geometry')
    ram = regions[2:]
    require(any(k == 4 and a <= buf < buf+capacity <= b for a, b, k in ram) and
            any(k == 3 and a == LOADER[graphics] and b >= a+0xd000 for a, b, k in ram) and
            (APP[graphics], APP[graphics]+0x1c000, 1) in ram, 'map buffer or EFI image storage')
    require([(a, b) for a, b, k in ram if not k] == ([(VIDEO[0], VIDEO[0]+3*MIB)] if graphics else []),
            'expected GOP reserved aperture only with ramfb')
    require(digest(' '.join(f'{x:x}' for x in fields).encode()) == MAPS[graphics][final], 'firmware map drift')
    return ram


def runs(regions, kinds, start, end):
    """Intersect the union of sorted, non-overlapping descriptors with the requested span."""
    result = []
    for lo, hi, kind in regions:
        a, b = max(lo, start), min(hi, end)
        if kind not in kinds or a >= b:
            continue
        if result and result[-1][1] == a:
            result[-1] = (result[-1][0], b)
        else:
            result.append((a, b))
    return result


def holes(start, end, covered):
    result = []
    for a, b in covered:
        require(start <= a < b <= end and not (a | b) % PAGE, 'interval order, bounds or alignment')
        if start < a:
            result.append((start, a))
        start = b
    if start < end:
        result.append((start, end))
    return result


def total(ranges):
    return sum(b-a for a, b in ranges)


def select(regions):
    candidates = []
    for start, end, kind in regions:
        base = ((start+BLOCK-1) & -BLOCK)+(VA % BLOCK)
        if kind == 7 and base < end and runs(regions, {7}, base, base+HEAD) == [(base, base+HEAD)]:
            candidates.append((-total(runs(regions, TYPES, base, base+SIZE)), base))
    require(candidates, 'no conventional head')
    return min(candidates)[1]


def compact(missing, slots):
    # A one-slot table must cover the entire hull. No range can just disappear.
    require(slots in (1, 64) and 0 < len(missing) <= 64, 'unexpected exclusion capacity')
    holes(PA+HEAD, LIMIT, missing)
    return [(missing[0][0], missing[-1][1])] if slots == 1 else list(missing)


def exterior(regions):
    result = []
    for lo, hi in ((BANK, PA), (LIMIT, END)):
        for a, b in runs(regions, {7}, lo, hi):
            a, b = (a+65535) & -65536, b & -65536
            if b-a >= MIB:
                result.append((a, b))
    require(len(result) <= 64, 'outside table overflow')
    return result


def table(ranges, capacity):
    require(0 < len(ranges) <= capacity, 'handoff table capacity')
    return b''.join(struct.pack('<QQ', a, b-a) for a, b in ranges).ljust(16*capacity, b'\0')


def arguments(length, video, usable):
    require(length in (14088, 15096) and video in (VIDEO, (0,)*6) and HEAD <= usable < SIZE and not usable % PAGE,
            'boot_args geometry')
    # Construct by ABI offset. MachineType, BootFlags, all padding and the command line tail remain zero.
    result = bytearray(0x480)
    struct.pack_into('<HH', result, 0, 2, 2)
    struct.pack_into('<4Q', result, 8, VA, PA, SIZE, TOP)
    struct.pack_into('<6Q', result, 0x28, *video)
    struct.pack_into('<QI', result, 0x60, VA+TREE-PA, length)
    struct.pack_into('<1024s', result, 0x6c, ARGS.encode('ascii'))
    struct.pack_into('<Q', result, 0x478, usable)
    return bytes(result)


def populated(clean, slots, excluded, outside):
    """Only mutate the four designated properties of the host's seed-redacted copy."""
    require(len(clean) == 14072+16*slots and slots in (1, 64), 'staged ADT length')
    tree = bytearray(clean)
    nodes = adt.decode(clean)
    chosen = nodes['/chosen']
    memory = nodes['/chosen/memory-map']
    require(chosen['random-seed'] == bytes(256) and set(memory) == {'name', 'TrustCache'}, 'ADT seed or memory map')
    for key, value in [('TrustCache', struct.pack('<QQ', TRUST, TRUST_SIZE)),
                       ('darwinboot-memory-excluded', table(excluded, slots)),
                       ('darwinboot-memory-outside', table(outside, 64)),
                       ('darwinboot-loader-inputs', struct.pack('<QQIIQ', 0, 0, 0xffffffff, 0, 0)*2)]:
        offset = property_offset(clean, key, len(value))
        node = memory if key == 'TrustCache' else chosen
        require(node[key] == bytes(len(value)), 'nonempty ADT handoff field: '+key)
        node[key] = value
        tree[offset:offset+len(value)] = value
    require(adt.decode(bytes(tree)) == nodes, 'unexpected ADT field changed')
    return bytes(tree)


@dataclass(frozen=True)
class Handoff:
    excluded: list
    outside: list
    usable: int
    boot_sha: str
    tree_sha: str
    extra: int

    def decisions(self, start):
        """Canonical runs of (physical address, length, is_excluded), including the intervening free page."""
        free = holes(start, LIMIT, self.excluded)
        return sorted((a, b-a, int(flag)) for flag, ranges in enumerate((free, self.excluded)) for a, b in ranges)


def handoff(sample, final, case, clean):
    graphic, slots = CASES[case]
    require(case != 'dirty-slot' and select(sample) == PA and (PA, PA+HEAD, 1) in final and
            PA+HEAD == TOP+max(32*MIB, SIZE//64) and TOP > TRUST+TRUST_SIZE > TREE > BOOT,
            'selected window, allocated head or reserved bootstrap tail')
    before = holes(PA, LIMIT, runs(sample, TYPES, PA, LIMIT))
    after = holes(PA, LIMIT, runs(final, TYPES, PA, LIMIT))
    # The original file buffer was still BootServicesData at selection time, then freed before EBS.
    app = APP[graphic]
    require(before == [(app-0x8801000, app), *after] and (app-0x8801000, app, 4) in sample and
            (PA+HEAD, app, 7) in final and len(after) == 2 and after[0][0] == app+0x1c000 and
            after[1][0]-after[0][1] == PAGE and after[1][1]-after[1][0] == 3*PAGE,
            'sample and final memory layouts')
    excluded = compact(after, slots)
    outside = exterior(final)
    require(len(outside) == 4 and (not graphic or any(a <= VIDEO[0] < VIDEO[0]+3*MIB <= b for a, b in excluded)),
            'outside count or unprotected framebuffer')
    usable = SIZE-total(excluded)
    args = arguments(len(clean), VIDEO if graphic else (0,)*6, usable)
    tree = populated(clean, slots, excluded, outside)
    return Handoff(excluded, outside, usable, digest(args), digest(tree), total(excluded)-total(after))
