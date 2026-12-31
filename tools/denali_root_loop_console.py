"""Trace each console call and reconcile active, overlapping milestone strips with RAM and temporal samples."""
import hashlib
from collections import Counter, defaultdict

import denali_interval_console as console
import denali_interval_stream as stream
import denali_root_loop_pixels as pixel
from denali_root_loop_wide_tcg import PAINTERS, screen, span, t, wide
from r0 import require

# Measured on this exact text trace. These counts depend on the emitted console strings.
COUNTS = {29: 205633, 30: 14596, 107: 42785, 73: 6231, 74: 7838, 76: 3149, 54: 2960, 59: 7157, 49: 1289}


def positions():
    cells = defaultdict(list)
    for pos in pixel.pristine():
        py, px = divmod((wide.START-screen.FB)//4+pos, screen.W)
        require(0 <= py < screen.H, 'outside ramfb')
        cells[px//8, py//16].append((pos, py % 16, px % 8))
    return cells


class Timeline:
    def __init__(self):
        self.cells = positions()
        self.font = screen.font(wide.field.TREE.parent)
        require(len(self.font) == 4096, 'unexpected console font')
        self.in_mark = False
        self.mark = None
        self.active = set()
        self.lower = {}
        self.snapshots = {}
        self.writes = Counter()
        self.counts = Counter()

    def boundary(self, name, word):
        if name == t.MARK:
            require(not self.in_mark, 'nested mark')
            self.in_mark, self.mark = True, word
        elif name == 'draw.return':
            require(self.in_mark, 'unpaired VM return')
            self.in_mark = False
            if self.mark in pixel.SLOTS:
                require(word == 1 and self.mark not in self.active, 'missing output or duplicate')
                self.active.add(self.mark)
                self.lower.update(pixel.tile(self.mark))
                if self.mark in pixel.ORDER:
                    # There is no paint between readback and VM return. Capture the exact state at that point.
                    self.snapshots[self.mark] = self.lower.copy()

    def paint(self, body):
        hit = console.PAINT_BODY.fullmatch(body)
        require(hit is not None, 'malformed or interrupted character trace')
        x, y, ch, attr, prev, old_attr, lr = (int(item, 16) for item in hit.groups()[:7])
        lr -= span.VA
        require(x < 100 and y < 37 and 32 <= ch < 127 and not attr and not old_attr and lr in PAINTERS and
                (32 <= prev < 127 if lr in PAINTERS[:2] else not prev) and
                (hit[8], hit[10]) in ((b'6', b'-ZC-'), (b'8', b'N---')) and
                hit[9] == (b'204' if self.active else b'3c4') and not self.in_mark and self.mark in COUNTS,
                'other console state or call site')
        self.counts[self.mark] += 1
        if not self.active or (x, y) not in self.cells:
            return
        require(lr == console.SCROLL+8, 'additional writer in the diagnostic area')
        for pos, gy, gx in self.cells[x, y]:
            if pos not in self.lower:
                continue
            old = self.font[prev*16+gy] >> gx & 1
            new = self.font[ch*16+gy] >> gx & 1
            if old != new:
                self.lower[pos] = new*0xffffff
                self.writes[self.mark] += 1

    def check(self):
        require(not self.in_mark and self.active == set(pixel.SLOTS) and dict(self.counts) == COUNTS and
                tuple(self.snapshots) == pixel.ORDER and self.lower == self.snapshots[140] and self.writes[49],
                'incomplete or unexpected console timeline')
        report = {'paint_calls': sum(self.counts.values()), 'calls_after_stage': list(map(list, self.counts.items())),
                  'pixel_writes_to_active_slots': sum(self.writes.values()),
                  'writes_after_stage': list(map(list, self.writes.items())), 'physical_cells': len(self.cells)}
        return self.snapshots, report


def project(path, syms):
    tracker = Timeline()
    names = {f'{pc:016x}'.encode(): k for k, pc in syms.items()}
    blocks = stream.blocks(path)
    result = bytearray(next(blocks))
    digest = hashlib.sha256(result)
    size = len(result)
    for block in blocks:
        digest.update(b' PC=')
        digest.update(block)
        size += 4+len(block)
        name = names.get(block[:16])
        if name == console.PAINT:
            tracker.paint(block[16:])
            continue
        if name in (t.MARK, 'draw.return'):
            require(block[16:21] == b' X00=', 'not a CPU record')
            tracker.boundary(name, int(block[21:37], 16) & 0xffffffff)
        result.extend(b' PC=')
        result.extend(block)
        require(len(result) < stream.MAX_FILE, 'other trace too large')
    samples, report = tracker.check()
    return result.decode('ascii'), samples, report | {'expanded_sha256': digest.hexdigest(), 'expanded_bytes': size}
