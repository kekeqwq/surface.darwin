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


def bootstrap_model(pa, va, size, pool):
    """Independently encode the two-root, six-page narrow prototype."""
    spans = cover(pa, va, size)
    end = pa+size
    require(pool % PAGE == 0 and pa <= pool < pool+16*PAGE <= end and
            spans[0][3] == spans[-1][3] == PAGE and len(spans) > 2,
            'pool or partial blocks')
    tables = [[0] * 512 for _ in range(6)]
    flags = 0x40000000000601
    for root, start in enumerate((pa, va)):
        require(start >> 30 == (start+size-1) >> 30, 'more than one L2 per root')
        tables[root][(start >> 30) & 255] = pool+(2+root)*PAGE | 3
        i = (start >> 21) & 511
        tables[2+root][i] = pool+4*PAGE | 3
        tables[2+root][i+len(spans)-1] = pool+5*PAGE | 3
        for j, (base, _, _, granule) in enumerate(spans[1:-1], 1):
            require(granule == BLOCK, 'unexpected interior mapping')
            tables[2+root][i+j] = base | flags
    for i, (base, _, length, _) in enumerate((spans[0], spans[-1]), 4):
        slot = (base % BLOCK)//PAGE
        for j in range(length//PAGE):
            tables[i][slot+j] = base+j*PAGE | flags | 2
    return tables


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
