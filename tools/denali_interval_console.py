"""Reconcile the differential XNU console painter with real bytes in the two virt display banks."""
import hashlib
import re
import struct
from collections import Counter, defaultdict

import denali_interval_pixels as pixels
import denali_interval_stream as stream
import denali_interval_wide as wide
from denali_interval_tcg import MARK, span
from r0 import require

INIT, PE, CREATE = '_initialize_screen', '_PE_initialize_console', '_PE_create_console'
UP, DOWN, CLEAR, PAINT = '_vc_scroll_up', '_vc_scroll_down', '_vc_clear_screen', '_vc_paint_char'
CONSOLE = (INIT, PE, CREATE, UP, DOWN, CLEAR, PAINT)
SCROLL = 0x4b5ca84
PAINTERS = (SCROLL, 0x4b5cd54, 0x4b55f08, 0x4b56424, 0x4b5be38)
INIT_CALLS = {0x5296010: CREATE, 0x51ef80c: INIT, 0x51ef7e8: INIT, 0x5264c70: INIT}
SLOTS = {**{x: 128+(x-42)*64 for x in range(42, 46)}, **{x: 2048+(x-80)*64 for x in range(80, 88)}}
# Reject a malformed or extra record rather than dropping an interrupt or an unknown event in a paint block.
REGISTERS = b''.join((b'\n' if i % 3 == 2 else b' ') + (b' SP' if i == 31 else f'X{i:02d}'.encode()) +
                     (b'=([0-9a-f]{16})' if i in (*range(6), 30) else b'=[0-9a-f]{16}') for i in range(32))
PAINT_BODY = re.compile(REGISTERS + rb'\nPSTATE=00000000([68])0400(204|3c4) (N---|-ZC-) EL1t  BTYPE=0\n')


def positions():
    """Index by physical 8x16 cell, not by the 2880-wide observer's logical coordinates."""
    cells = defaultdict(list)
    for step, start in SLOTS.items():
        for y in range(32, 64):
            for x in range(start, start+64):
                pos = y*pixels.WIDTH+x
                py, px = divmod((wide.START-wide.SCREEN.FB)//4+pos, wide.SCREEN.W)
                require(py < wide.SCREEN.H, 'outside ramfb')
                cells[px//8, py//16].append((step, pos, py % 16, px % 8))
    require(len(cells) == 792 and sum(map(len, cells.values())) == 24576, 'different logical overlap')
    return cells


class History:
    """Replay only actual writes after a tile's own successful return. Never fill missing guest pixels."""
    def __init__(self, font):
        require(len(font) == 256*16, 'not the 8x16 ISO font')
        self.font = font
        self.cells = positions()
        self.active = set()
        self.latest = {}
        self.writes = Counter()
        self.counts = Counter()
        self.touching = 0
        self.mark = None
        self.in_mark = False

    def boundary(self, name, w0):
        if name == MARK:
            require(not self.in_mark, 'nested mark')
            self.mark, self.in_mark = w0, True
        if name == 'draw.return':
            require(self.in_mark, 'unpaired draw')
            self.in_mark = False
            if self.mark in SLOTS:
                require(w0 == 1 and self.mark not in self.active, 'old slot failed or repeated')
                self.active.add(self.mark)

    def paint(self, body):
        m = PAINT_BODY.fullmatch(body)
        require(m is not None, 'malformed paint or intervening event')
        x, y, ch, attr, prev, old_attr, lr = (int(v, 16) for v in m.groups()[:7])
        lr -= span.VA
        require(x < 100 and y < 37 and 32 <= ch < 127 and not attr and not old_attr and lr in PAINTERS and
                (32 <= prev < 127 if lr in PAINTERS[:2] else not prev) and
                (m[8], m[10]) in ((b'6', b'-ZC-'), (b'8', b'N---')) and
                m[9] == (b'204' if self.active else b'3c4') and not self.in_mark and
                self.mark in (29, 30, 107, 73, 74, 76, 54, 59), 'unexpected console ABI, caller or timing')
        self.counts[self.mark] += 1
        if not self.active or (x, y) not in self.cells:
            return
        # In this fixed trace only gc_scroll_up's same-color branch reaches these cells after S042.
        require(lr == SCROLL, 'other writer to the sampled area')
        self.touching += 1
        for slot, pos, gy, gx in self.cells[x, y]:
            if slot not in self.active:
                continue
            old = self.font[prev*16+gy] >> gx & 1
            new = self.font[ch*16+gy] >> gx & 1
            if old != new:  # vc_paint_char_32 skips equal foreground/background bits.
                self.latest[pos] = new*0xffffff
                self.writes[self.mark] += 1

    def check(self, raw):
        changed = pixels.mismatch(raw)
        values = struct.unpack(f'<{pixels.WIDTH*pixels.HEIGHT}I', raw)
        require(not self.in_mark and self.active == set(SLOTS) and all(changed) and
                all(values[pos] == color for pos, color in self.latest.items()) and
                all(pos in self.latest for region in changed for pos in region), 'unexplained console pixel')
        mismatches = list(map(len, changed))
        require(0 < sum(mismatches) <= len(self.latest) <= 24576, 'empty or unbounded overwrite')
        return {'paint_calls': sum(self.counts.values()), 'paint_calls_after_mark': sorted(map(list, self.counts.items())),
                'intersecting_cells': len(self.cells), 'intersecting_calls_after_first_tile': self.touching,
                'writes_after_slot_return': sum(self.writes.values()), 'writes_after_mark': sorted(map(list, self.writes.items())),
                'distinct_written_pixels': len(self.latest), 'old_pixels_examined': 24576,
                'changed_per_slot': mismatches, 'changed_pixels': sum(mismatches), 'unexplained_pixels': 0}


def project(path, symbols, aperture):
    """Verify every character block and retain all other CPU and trace events for the common parser."""
    history = History(wide.SCREEN.font(wide.field.TREE.parent))
    names = {f'{pc:016x}'.encode(): name for name, pc in symbols.items()}
    blocks = stream.blocks(path)
    prefix = next(blocks)
    rest = bytearray(prefix)
    digest = hashlib.sha256(prefix)
    size = len(prefix)
    for block in blocks:
        digest.update(b' PC=')
        digest.update(block)
        size += 4+len(block)
        name = names.get(block[:16])
        if name == PAINT:
            history.paint(block[16:])
        else:
            if name in (MARK, 'draw.return'):
                require(block[16:21] == b' X00=', 'missing mark register')
                history.boundary(name, int(block[21:37], 16) & 0xffffffff)
            rest.extend(b' PC=')
            rest.extend(block)
            require(len(rest) < stream.MAX_FILE, 'non-paint trace exceeded original limit')
    return rest.decode('ascii'), history.check(aperture) | {'expanded_sha256': digest.hexdigest(), 'expanded_bytes': size}


def control(rows, mode):
    events = [(i, r) for i, r in enumerate(rows) if r.name in CONSOLE]
    if mode == 'pilot':
        require(not events, 'unexpected console trace in pilot')
        return None
    require(mode in ('graphics', 'text') and [(i, r.name) for i, r in events] == [(41, CREATE), (42, INIT), (189, INIT)],
            'changed console path or unexpected paint')
    create, init, acquire = (r for _, r in events)
    require([r.lr-span.VA for _, r in events] == [0x5296010, 0x51ef80c if mode == 'graphics' else 0x51ef7e8, 0x5264c70]
            and create.psr == init.psr == 0x3c4 and acquire.psr == 0x204 and init.args[0] != 0 and
            init.args[1] == (1 if mode == 'graphics' else 2) and acquire.args[:2] == (0, 4) and
            rows[188].name == 'draw.return' and rows[190].name == MARK and rows[190].w0 == 44, 'console mode mismatch')
    return [init.args[1], acquire.args[1]]
