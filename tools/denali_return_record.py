"""Decode a return-code bank. Unlike S111 on the predecessor, this has a CRC."""
import binascii
import struct

from denali_request_photo import row
from r0 import require

STEPS = (111, 54, 59, 46)


def packet(first, result, last):
    require(all(type(x) is int and 0 <= x < 1 << 32 for x in (first, result, last)), 'not three words')
    head, crc = last >> 16, last & 65535
    saved, phase = (first >> 16) & 15, (head >> 8) & 15
    step = head & 255
    before, after = first & 255, (first >> 8) & 255
    require(first >> 20 == 0xd1a and head >> 12 == 15 and step in STEPS and
            saved & 9 == 9 and saved & phase == saved and (step != 111 or phase == saved) and not after & ~before and
            binascii.crc_hqx(struct.pack('<IIH', first, result, head), 65535) == crc, 'invalid step, tags, loads or CRC')
    return {'step': step, 'phase_on_return': saved, 'phase': phase, 'result_u32': result,
            'load_requests': before, 'load_returns': after}


def decode(sample, anchors, label):
    attempts = [row(sample, anchors, n) for n in (0, 2, 4)]
    require(attempts[0] == attempts[1] == attempts[2], 'inconsistent photo sampling')
    words, tags = attempts[0]
    rec = packet(*words)
    require(tags == rec['phase'], 'partial packet repaint')
    # An intermediate label can coexist with the last fully published packet.
    # Never treat an older packet as evidence for a later step.
    return rec | {'words': words, 'label_matches': label == f'S{rec["step"]:03d}'}
