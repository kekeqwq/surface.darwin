"""Fixed synthetic SAM messages and independent transition, HID and ACK expectations. No live input."""
import binascii
import hashlib
import struct
import subprocess
import tempfile
from pathlib import Path

from host import CFLAGS
from r0 import SP, require, sha
from sources import ROOT, check

SAM = SP/'drivers/sam-hid'
CASES = ('disabled', 'input', 'bad-crc')


def frame(kind, seq, payload):
    def checked(part):
        return part+struct.pack('<H', binascii.crc_hqx(part, 0xffff))
    return b'\xaa\x55'+checked(struct.pack('<BHB', kind, len(payload), seq))+checked(payload)


def pad(scan, *contacts, button=0):
    require(len(contacts) <= 5, 'pad contacts')
    body = b''.join(struct.pack('<BHH', 3+4*cid, x, y) for cid, x, y in contacts)
    return b'\x04'+body.ljust(25, b'\0')+struct.pack('<HBB', scan, len(contacts), button)


def vectors():
    # Expected transitions and outgoing bytes are specified independently of the decoder and device.
    def key(usage, down, page=7):
        return 1, page, usage, down
    def ptr(x=0, y=0, button=0):
        return 2, x, y, button
    def keyboard(mod=0, *keys):
        return bytes((5, mod, 0, *keys)).ljust(9, b'\0')
    def mouse(x=0, y=0, button=0, wheel=0, pan=0):
        return struct.pack('<BBhhbb', 26, button, x, y, wheel, pan)
    def keys(mod=0, *usages):
        return bytes((1, mod, *usages)).ljust(24, b'\0')
    frames, events, reports = [], [], []
    def send(iid, data, transitions=(), output=(), *, status=1, source=2):
        i = len(frames)
        kind = 0 if i % 3 == 2 else 128
        seq = (248+i) % 256
        body = struct.pack('<BBBBBHB', 128, 21, 0, source, iid, 21, 0)+data
        events.extend(transitions)
        reports.extend(output)
        frames.append((frame(kind, seq, body), frame(64, seq, b'') if kind else b'', status, len(events)))
    # The final slot is outside the unmodified ten-key parser. Repeated, malformed, foreign and
    # rollover samples must not turn the held key into a release.
    a = b'\x01\x02'+bytes(21)+b'\x04'
    send(1, a, [key(225, 1), key(4, 1)], [keyboard(2), keyboard(2, 4)])
    send(1, a)
    send(1, keys(0, 1), status=2)
    send(1, keys(0, *range(4, 11)), status=2)
    send(1, keys()[:-1], status=-1)
    send(1, keys(), source=1, status=0)
    send(2, keys(), status=0)
    send(1, keys(0, 5, 5), [key(4, 0), key(225, 0), key(5, 1)], [keyboard(2), keyboard(), keyboard(0, 5)])
    send(1, keys(), [key(5, 0)], [keyboard()])
    send(1, keys(0, *range(4, 10)), [key(i, 1) for i in range(4, 10)], [keyboard(0, *range(4, i+1)) for i in range(4, 10)])
    send(1, keys(), [key(i, 0) for i in range(4, 10)], [keyboard(0, *([0]*(i-3)), *range(i+1, 10)) for i in range(4, 10)])
    send(1, b'\x03\xe9\0', [key(233, 1, 12)], [b'\x06\xe9\0'])
    send(1, b'\x03\0\0', [key(233, 0, 12)], [b'\x06\0\0'])
    send(3, b'\x02\x01\xfa\x04', [ptr(-6, 4, 1)], [mouse(-6, 4, 1)])
    send(3, b'\x02\0\0\0', [ptr()], [mouse()])
    send(3, b'\x81'+bytes(18), status=0)
    send(3, pad(65535, (3, 1000, 500)))
    send(3, pad(0, (3, 1008, 496)), [ptr(10, -5)], [mouse(10, -5)])
    send(3, pad(1, (3, 1008, 496), button=1), [ptr(0, 0, 1)], [mouse(0, 0, 1)])
    send(3, pad(2, (3, 1012, 504), (1, 800, 700), button=1), [ptr(5, 10, 1)], [mouse(5, 10, 1)])
    send(3, pad(3), [ptr()], [mouse()])
    send(3, pad(4, (0, 800, 500), (2, 1100, 500)))
    scroll = (3, 32768, -32768, 0)
    send(3, pad(5, (2, 1090, 510), (0, 790, 510)), [scroll])
    send(3, pad(6, (0, 780, 520), (2, 1080, 520)), [scroll], [mouse(wheel=1, pan=-1)])
    send(3, pad(7, (0, 780, 520), (2, 1080, 520), button=1), [ptr(0, 0, 2)], [mouse(0, 0, 2)])
    send(3, pad(8), [ptr()], [mouse()])
    send(3, pad(9, *((i, 100*i, 50*i) for i in range(5))), status=3)
    # Exercise an explicit offline/disconnect notification while modifiers, key, consumer and button are down.
    send(1, keys(1, 6), [key(224, 1), key(6, 1)], [keyboard(1), keyboard(1, 6)])
    send(1, b'\x03\x23\x02', [key(547, 1, 12)], [b'\x06\x23\x02'])
    send(3, pad(10, (5, 1924, 1049), button=1), [ptr(0, 0, 1)], [mouse(0, 0, 1)])
    events.extend([key(6, 0), key(224, 0), key(547, 0, 12), ptr()])
    reports.extend([keyboard(1), keyboard(), b'\x06\0\0', mouse()])
    return frames, events, reports


def wire_images(frames):
    clean = b''.join(row[0] for row in frames)
    bad = b''.join(raw[:-1]+bytes([raw[-1] ^ 1]) for raw, *_ in frames)
    require(clean.count(b'\xaa\x55') == bad.count(b'\xaa\x55') == len(frames), 'embedded sync in fixture')
    return clean, bad


def header():
    frames, events, reports = vectors()
    def values(data):
        return '{'+','.join(str(v) for v in data)+'}'
    def array(kind, name, entries):
        return 'static const '+kind+' '+name+'[] = {\n'+',\n'.join(entries)+'\n};\n'
    clean, bad = wire_images(frames)
    return ('/* Only compiled into the host and TCG receiver tests. */\n'+
            array('uint8_t', 'wire_ok', [values(clean)[1:-1]])+array('uint8_t', 'wire_bad', [values(bad)[1:-1]])+
            array('struct frame_spec', 'frame_specs', ['{'+f'{b[2]},{b[5]},{rc},{n},'+values(ack or [0])+'}'
                                                      for b, ack, rc, n in frames])+
            array('struct sample_event', 'sample_events', [values(e) for e in events])+
            array('struct sample_report', 'sample_reports', ['{'+str(len(b))+','+values(b)+'}' for b in reports]))


def host():
    check('sp11')
    frames, events, reports = vectors()
    src = ROOT/'tests/cover.c'
    with tempfile.TemporaryDirectory(prefix='denali-cover-') as work:
        w = Path(work)
        (w/'cover_vectors.h').write_text(header())
        subprocess.run(['xcrun', '--sdk', 'macosx', 'clang', *CFLAGS, '-UNDEBUG', '-I', SP/'include', '-I', SAM,
                        '-I', ROOT/'probe', '-I', w, src, ROOT/'probe/cover.c', SAM/'sam-frame.c', SAM/'sam-hid-parse.c',
                        '-o', w/'test'], cwd=w, timeout=60, check=True)
        summary = subprocess.check_output([w/'test'], cwd=w, text=True, timeout=30).strip()
        print(summary)
        require(summary == f'PASS: {len(frames)} frames, {len(events)} events, 256 fragment sizes, CRC and detached controls',
                'receiver host test')
    return {'test': sha(src), 'fixture': hashlib.sha256(header().encode()).hexdigest(),
            'frames': len(frames), 'events': len(events), 'reports': len(reports), 'fragments': 256,
            'unadapted_key_22_missed': True, 'unadapted_touch_04_missed': True, 'sanitizers': ['address', 'undefined']}


if __name__ == '__main__':
    print(host())
