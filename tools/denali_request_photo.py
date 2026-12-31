"""Read both rows of the Denali debugger-request capture from measured delimiter/midpoint centers."""
from statistics import median

import denali_ec0_trace as ec0
import denali_request_control as request
from r0 import require


def row(sample, anchors, radius):
    """Slot 0 (green), slot 56 (first cell of byte 6, counting from 0), slot 110 (purple)."""
    (left, top), (middle, mid), (right, bottom) = anchors
    require(left < middle < right and type(radius) is int and 0 <= radius <= 5, 'incorrect anchors')
    a = ((right-left)*56/(middle-left)-110)/54
    require(abs(a) < .4, 'excessive perspective or misplaced center')

    def color(i):
        t = i/110
        x = left+(right-left)*t/(1+a*(1-t))
        y = top+(mid-top)*(x-left)/(middle-left) if x <= middle else mid+(bottom-mid)*(x-middle)/(right-middle)
        span = range(-radius, radius+1)
        samples = [sample(round(x)+dx, round(y)+dy) for dy in span for dx in span]
        return tuple(median(v) for v in zip(*samples, strict=True))

    r, g, b = color(0)
    require(g-max(r, b) > 35, 'no green delimiter')
    r, g, b = color(110)
    require(min(r, b)-g > 35, 'no purple delimiter')
    words = [0, 0, 0]
    for n in range(96):
        r, g, b = color(1+n+n//8+n//32)
        require(abs(r-b) > 55 and g > 45, f'uncertain bit {n}')
        words[n//32] |= int(b > r) << (n % 32)
    flags = 0
    for i in range(4):
        r, g, b = color(110+(30+i*20)/24)
        require(abs(r-g) > 35 and max(r, g)-b > 25, f'uncertain phase {i}')
        flags |= int(g > r) << i
    return words, flags


def decode(sample, upper, lower):
    samples = [(row(sample, upper, n), row(sample, lower, n)) for n in (0, 2, 4)]
    require(samples[0] == samples[1] == samples[2], 'inconsistent sample widths')
    (a, phase), (b, other) = samples[0]
    op, fault = request.packet(*a), ec0.packet(*b)
    require(phase == other == op['phase'] and fault['word'] == 0xe7ffdeff and fault['kc_offset'] == 0x49715e0,
            'other build, trap or phase; do not attribute this pair')
    return {'upper': a, 'lower': b, 'request': op, 'fault': fault, 'phase': phase}
