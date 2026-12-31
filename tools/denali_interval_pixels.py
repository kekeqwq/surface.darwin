"""Decode unmodified virt-only center samples and the terminal 2880x64 RAM aperture."""
import struct

import denali_interval as interval
import denali_interval_photo as photo
from denali_method_live import font
from r0 import require

GREEN, PURPLE = 0xff20e040, 0xffd040ff
ONE, ZERO, RED = 0xff00e0ff, 0xffffb020, 0xffb04040
WHITE, BLACK, CYAN = 0xffffffff, 0xff000000, 0xff00ffff
# BGRX bytes 0f 0c 0b 00: UniXNU Ui.c mBackground survives in the unused graphics slots.
BACKGROUND = 0x000b0c0f
WIDTH, HEIGHT = 2880, 64
BITS = tuple(138+24*(n+1+n//8+n//32) for n in range(96))
GEOMETRY = photo.Measurement(
    tuple((10+24*i, 16) for i in range(4)), (4, 4), ((138, 16), (1482, 16), (2778, 16)),
    tuple(((BITS[n], 16), (BITS[n+7], 16)) for n in range(0, 96, 8)),
    tuple((2808+20*i, 16) for i in range(4)), tuple((144+64*i, 48) for i in range(8)),
    tuple((646+16*i, 48) for i in range(10)), tuple((2064+64*i, 48) for i in range(8)))
POINTS = (*((24*c+x*4+2, 4+y*4) for c in range(4) for y in range(7) for x in range(5)),
          *((x, 16) for x in (138, *BITS, 2778)), *GEOMETRY.tags, *GEOMETRY.milestones,
          *GEOMETRY.progress, *GEOMETRY.returns, (0, 0), (95, 31))


def interval_centers(pixels, *, background=0):
    """S046 onward, read without a step argument. Do not infer any earlier or overwritten tile."""
    require(len(pixels) == 270 and all(type(v) is int and 0 <= v <= 0xffffffff for v in pixels), 'invalid pixel list')
    require(all(p in (WHITE, BLACK) for p in pixels[:140]) and tuple(pixels[-2:]) == (BLACK, BLACK), 'status palette')
    letters = font()
    label = ''
    for start in range(0, 140, 35):
        glyph = tuple(sum(int(pixels[j+i] == WHITE) << (4-i) for i in range(5)) for j in range(start, start+35, 5))
        require(glyph in letters, 'unrecognized glyph')
        label += letters[glyph]
    require(pixels[140] == GREEN and pixels[237] == PURPLE and all(p in (ONE, ZERO) for p in pixels[141:237]) and
            all(p in (RED, GREEN) for p in pixels[238:242]), 'wire or tag palette')
    words = [sum(int(pixels[k+i] == ONE) << i for i in range(32)) for k in (141, 173, 205)]
    step = words[2] >> 16 & 255
    record = (interval.packet if step in interval.STEPS else interval.counts.packet)(*words)
    tags = sum(int(v == GREEN) << i for i, v in enumerate(pixels[238:242]))
    require(label == f'S{step:03d}' and tags == record['phase'], 'label, packet or tags disagree')
    done = photo.ORDER[:photo.ORDER.index(step)+1]
    require(background in (0, BACKGROUND) and
            all(p == (WHITE if s in done else background) for s, p in enumerate(pixels[246:250], 46)) and
            all(p == (GREEN if s in done else 0) for s, p in enumerate(pixels[250:260], 126)),
            'wrong interval progress')
    return record | {'words': words, 'label': label, 'green': pixels[250:260].count(GREEN), 's049': pixels[249] == WHITE}


def centers(pixels):
    """The positive test requires *all* lower tiles, including the older white and cyan history."""
    record = interval_centers(pixels, background=BACKGROUND)
    require(all(p == WHITE for p in pixels[242:246]) and all(v == CYAN for v in pixels[260:268]),
            'wrong lower progress or return tiles')
    return record


def terminal(raw, captured, *, overlap=False):
    """Positive and negative controls have disjoint criteria. Never synthesize missing pixels."""
    require(len(raw) == WIDTH*HEIGHT*4, 'short or extended aperture')
    values = struct.unpack(f'<{WIDTH*HEIGHT}I', raw)
    require(tuple(captured) == tuple(values[y*WIDTH+x] for x, y in POINTS), 'terminal trace differs from RAM')
    rec = interval_centers(captured) if overlap else centers(captured)

    def sample(x, y):
        require(0 <= x < WIDTH and 0 <= y < HEIGHT, 'outside banks')
        v = values[y*WIDTH+x]
        return v >> 16 & 255, v >> 8 & 255, v & 255

    if overlap:
        require(rec['label'] == 'S049' and any(p != WHITE for p in captured[242:246]) and
                any(p != CYAN for p in captured[260:268]), 'not the console overlap control')
        for radius in (0, 2, 5):
            require(photo.by_byte(sample, GEOMETRY, radius) == (rec['words'], rec['phase']), 'changed wire samples')
    else:
        observed = photo.decode(sample, GEOMETRY)
        require(rec['label'] == observed['label'] == 'S049' and rec['words'] == observed['words'] and
                rec['phase'] == observed['phase'] and observed['return_tiles'] == ['cyan']*8, 'other terminal frame')
    glyphs = {ch: glyph for glyph, ch in font().items()}
    count = 0

    def check(y, x, pattern):
        nonlocal count
        pos = y*WIDTH+x
        require(values[pos:pos+len(pattern)] == pattern, f'wrong terminal pixels at ({x}, {y})')
        count += len(pattern)

    for y in range(32):
        for i, ch in enumerate(rec['label']):
            line = glyphs[ch][(y-2)//4] if 2 <= y < 30 else 0
            check(y, 24*i, tuple(WHITE if x < 20 and line & (16 >> (x//4)) else BLACK for x in range(24)))
        for i, x in enumerate((138, *BITS, 2778)):
            color = captured[140+i] if 4 <= y < 28 else BLACK
            check(y, x-10, (color,)*20 + (BLACK,)*4)
        for i, (x, _) in enumerate(GEOMETRY.tags):
            color = captured[238+i] if 4 <= y < 28 else BLACK
            check(y, x-8, (color,)*16 + (BLACK,)*4)
        check(y+32, 384, ((WHITE,)*32+(0,)*32)*4)
        check(y+32, 640, ((GREEN,)*12+(BLACK,)*4)*10)
        if not overlap:
            check(y+32, 128, ((WHITE,)*32+(0,)*32)*4)
            check(y+32, 2048, ((CYAN,)*32+(0,)*32)*8)
    return count


def mismatch(raw):
    """Measure every old pixel rather than classifying a dark center as a missed call."""
    require(len(raw) == WIDTH*HEIGHT*4, 'wrong aperture size')
    values = struct.unpack(f'<{WIDTH*HEIGHT}I', raw)
    results = []
    for start in (*range(128, 384, 64), *range(2048, 2560, 64)):
        color = WHITE if start < 384 else CYAN
        changed = []
        for y in range(32, 64):
            for dx in range(64):
                pos = y*WIDTH+start+dx
                if values[pos] != (color if dx < 32 else 0):
                    require(values[pos] in (0, 0xffffff), 'unexpected non-console color')
                    changed.append(pos)
        results.append(changed)
    return results
