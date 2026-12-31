"""Cross-check the 279 raw samples and the full terminal window without recovering or changing any bit."""
import struct
from itertools import pairwise

import denali_interval as interval
import denali_root_loop_control as control
from denali_interval_pixels import (
    BACKGROUND,
    BITS,
    BLACK,
    CYAN,
    GEOMETRY,
    GREEN,
    HEIGHT,
    ONE,
    POINTS,
    PURPLE,
    RED,
    WHITE,
    WIDTH,
    ZERO,
    font,
    photo,
)
from denali_root_loop_verify import ORDER
from r0 import require

SAMPLES = (*POINTS, (614, 48), (630, 48), (639, 48), *((x, 48) for x in (28, 44, 60, 76, 92, 108)))
# Split the right half of S049 into two independent strips. They are initially cleared by S049.
SLOTS = {**{n: (128+64*(n-42), 64, WHITE) for n in range(42, 50)},
         **{n: (2048+64*(n-80), 64, CYAN) for n in range(80, 88)},
         **{n: (640+16*(n-126), 16, GREEN) for n in range(126, 136)},
         136: (608, 16, GREEN), 137: (624, 16, GREEN), 138: (16, 96, GREEN), 140: (80, 32, GREEN)}


def tile(step):
    x, width, color = SLOTS[step]
    line = (color,)*12+(BLACK,)*4 if width == 16 else (color,)*32+(0,)*32
    if step in (138, 140):
        line = (GREEN,)*24+(BLACK,)*(width-24)
    return {y*WIDTH+x+i: v for y in range(32, 64) for i, v in enumerate(line)}


def pristine():
    result = {}
    for stage in SLOTS:
        result.update(tile(stage))
    require(len(result) == 40960, 'different lower region')
    return result


def packet(words):
    step = words[2] >> 16 & 255
    return (control.packet if step in control.STEPS else interval.counts.packet)(*words)


def centers(values, *, observed=None):
    """In text mode, observed contains only slots already painted, including captured console writes."""
    require(len(values) == len(SAMPLES) == 279 and
            all(type(v) is int and 0 <= v <= 0xffffffff for v in values), 'invalid pixels')
    require(all(v in (WHITE, BLACK) for v in values[:140]) and tuple(values[268:270]) == (BLACK, BLACK),
            'bad status palette')
    table = font()
    label = ''
    for start in range(0, 140, 35):
        glyph = tuple(sum(int(values[j+i] == WHITE) << (4-i) for i in range(5)) for j in range(start, start+35, 5))
        require(glyph in table, 'not a glyph')
        label += table[glyph]
    require(values[140] == GREEN and values[237] == PURPLE and all(c in (ONE, ZERO) for c in values[141:237]) and
            all(c in (RED, GREEN) for c in values[238:242]), 'wire or tag palette')
    words = [sum(int(values[k+i] == ONE) << i for i in range(32)) for k in (141, 173, 205)]
    rec = packet(words)
    step = rec['step']
    tags = sum(int(v == GREEN) << i for i, v in enumerate(values[238:242]))
    require(step in ORDER and label == f'S{step:03d}' and tags == rec['phase'], 'label, packet and tags disagree')
    done = ORDER[:ORDER.index(step)+1]
    if observed is None:
        expected = [WHITE]*4+[WHITE if n in done else BACKGROUND for n in range(46, 50)]
        expected += [GREEN if n in done else 0 for n in range(126, 136)]+[CYAN]*8
        extra = [GREEN if n in done else (0 if 49 in done else BACKGROUND) for n in (136, 137)]
        extra.append(BLACK if 137 in done else (0 if 49 in done else BACKGROUND))
        if 138 in done:
            extra.extend((GREEN, BLACK, BLACK, BLACK, GREEN if 140 in done else BLACK, BLACK))
        else:
            extra.extend([0]*6)
        require(list(values[242:268]) == expected and list(values[270:]) == extra, 'wrong progress '+label)
    else:
        require(step in observed, 'missing write ledger')
        for j in (*range(242, 268), *range(270, 279)):
            x, y = SAMPLES[j]
            require(values[j] == observed[step].get(y*WIDTH+x, 0), 'console or progress readback drift')
    return rec | {'words': words, 'label': label, 'crc16': f'{words[-1] & 65535:04x}',
                  'green_centers_126_to_135': values[250:260].count(GREEN),
                  'green_centers_136_to_137': values[270:272].count(GREEN), 's049_center': values[249] == WHITE}


def terminal(raw, captured, *, observed=None):
    require(len(raw) == WIDTH*HEIGHT*4, 'wrong aperture size')
    vals = struct.unpack(f'<{WIDTH*HEIGHT}I', raw)
    require(tuple(captured) == tuple(vals[y*WIDTH+x] for x, y in SAMPLES), 'terminal trace differs from RAM')
    rec = centers(captured, observed=observed)

    def sample(x, y):
        require(0 <= x < WIDTH and 0 <= y < HEIGHT, 'outside banks')
        v = vals[y*WIDTH+x]
        return v >> 16 & 255, v >> 8 & 255, v & 255

    want = (rec['words'], rec['phase'])
    require(rec['label'] == 'S140' and all(photo.status(sample, GEOMETRY, r) == 'S140' for r in (0, 1)) and
            all(interval.row(sample, GEOMETRY.anchors, r) == want for r in (0, 2, 4)) and
            all(photo.by_byte(sample, GEOMETRY, r) == want for r in (0, 2, 5)), 'independent raw decoding failed')
    glyphs = {ch: glyph for glyph, ch in font().items()}
    count = 0

    def check(y, x, pattern):
        nonlocal count
        start = y*WIDTH+x
        require(vals[start:start+len(pattern)] == pattern, f'wrong terminal pixels at ({x}, {y})')
        count += len(pattern)

    for y in range(32):
        for i, ch in enumerate(rec['label']):
            line = glyphs[ch][(y-2)//4] if 2 <= y < 30 else 0
            check(y, 24*i, tuple(WHITE if x < 20 and line & (16 >> (x//4)) else BLACK for x in range(24)))
        for i, x in enumerate((138, *BITS, 2778)):
            color = captured[140+i] if 4 <= y < 28 else BLACK
            check(y, x-10, (color,)*20+(BLACK,)*4)
        for i, (x, _) in enumerate(GEOMETRY.tags):
            color = captured[238+i] if 4 <= y < 28 else BLACK
            check(y, x-8, (color,)*16+(BLACK,)*4)
    expected = pristine()
    lower = expected if observed is None else observed[140]
    require(count == 80896 and lower.keys() == expected.keys() and all(vals[pos] == val for pos, val in lower.items()),
            'unexplained lower pixel')
    changed = [pos for pos in expected if expected[pos] != vals[pos]]
    require(all(vals[pos] in (0, 0xffffff) and pos % WIDTH >= 128 and not 608 <= pos % WIDTH < 640 for pos in changed),
            'unexpected changed value or lost new marker')
    edges = (16, 112, 128, 384, 608, 640, 800, 2048, 2560)
    return {'compared': count+len(expected), 'unchanged': count+len(expected)-len(changed),
            'changed': len(changed), 'by_column': {f'{a}-{b-1}': sum(a <= i % WIDTH < b for i in changed)
             for a, b in pairwise(edges) if a not in (112, 800)}, 'unexplained': 0}
