"""Offline geometry for a future head-only Denali VM handoff. No table or device writes."""
import json

from r0 import require

PAGE = 4096
BLOCK = 2 << 20
BASE = 0x880004000
VA = 0xfffffff007004000
HEAD = 0xe878000
USED = 0x8878000


def cover(pa, va, size):
    require(all(type(v) is int and 0 <= v < 1 << 64 for v in (pa, va, size)) and
            size and not (pa | va | size) % PAGE and pa % BLOCK == va % BLOCK and
            size <= (1 << 64)-max(pa, va), 'unaligned or overflowing mapping')
    result = []
    while size:
        length = min(size, BLOCK-(pa % BLOCK))
        granule = BLOCK if length == BLOCK else PAGE
        result.append((pa, va, length, granule))
        pa, va, size = pa+length, va+length, size-length
    return result


def plan():
    maps = cover(BASE, VA, HEAD)
    blocks = sum(length // BLOCK for _, _, length, g in maps if g == BLOCK)
    pages = sum(length // PAGE for _, _, length, g in maps if g == PAGE)
    require(sum(length for _, _, length, _ in maps) == HEAD and HEAD-USED == 96 << 20,
            'geometry inconsistent')
    return dict(head=[hex(BASE), hex(BASE+HEAD)], allocation_top=hex(BASE+USED),
                reserve_bytes=HEAD-USED, complete_2mib_blocks=blocks, partial_boundary_pages=pages,
                first_page_fragment_bytes=maps[0][2], last_page_fragment_bytes=maps[-1][2],
                scope='host geometry only; no page permissions, handoff or allocation inferred')


if __name__ == '__main__':
    print(json.dumps(plan(), indent=2))
