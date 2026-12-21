"""Denali Type Cover report layouts. Only --surface reads two cached sysfs descriptors, never live input."""
import argparse
import hashlib
import inspect
import json
import subprocess

from r0 import require
from sources import ROOT

# Exact VID:PID, SSAM instance, bound Linux driver, size and static descriptor digest.
DEVICES = {
    '09AE': (1, 'hid-generic', 288, '2682a58c7ad52acd3b790c1425c3aabb80a7cfe08c999a8b1dbda1e2a1d24bde'),
    '09AF': (3, 'hid-multitouch', 697, '5a9efe5a41e955cb59d6bfc845c39e5d07ef42c33d4b1cb6b76e38e109d72844'),
}
EVIDENCE = ROOT/'evidence/cover.json'


def remote(devices):
    import hashlib
    import json
    import os
    import platform
    from pathlib import Path
    if os.geteuid() == 0 or platform.machine() != 'aarch64' or (
            Path('/sys/class/dmi/id/product_name').read_text().strip() != 'Microsoft Surface Pro, 11th Edition'):
        raise SystemExit('expected unprivileged Denali Linux session')
    data = {}
    for pid, (iid, driver, size, digest) in devices.items():
        link, = Path('/sys/bus/hid/devices').glob(f'0019:045E:{pid}.*')
        node = link.resolve(strict=True)
        parent = Path(f'/sys/bus/surface_aggregator/devices/01:15:02:{iid:02X}:00').resolve(strict=True)
        path = node/'report_descriptor'
        if parent not in node.parents or (node/'driver').resolve(strict=True).name != driver or path.is_symlink():
            raise SystemExit('unexpected HID binding')
        raw = path.read_bytes()
        if len(raw) != size or hashlib.sha256(raw).hexdigest() != digest or path.read_bytes() != raw:
            raise SystemExit('different or unstable cached HID descriptor')
        data[pid] = raw.hex()
    print(json.dumps(data))


def fetch():
    code = inspect.getsource(remote)+f'\nremote({DEVICES!r})\n'
    result = subprocess.run(['ssh', '-T', '-oBatchMode=yes', '-oConnectTimeout=8', '-oStrictHostKeyChecking=yes',
                             '-oUpdateHostKeys=no', '-oForwardAgent=no', '-oClearAllForwardings=yes', '-oControlPath=none',
                             '-oPermitLocalCommand=no', 'surface', 'python3 -IB -'],
                            input=code.encode(), stdout=subprocess.PIPE, timeout=25, check=True)
    return {k: bytes.fromhex(v) for k, v in json.loads(result.stdout).items()}


def parse(raw):
    """Short-item subset used by these numbered reports. Bit offsets exclude the report ID."""
    require(0 < len(raw) <= 4096, 'descriptor length')
    pos = depth = 0
    globals_, stack, local, totals, fields = {}, [], [], {}, {}
    while pos < len(raw):
        prefix = raw[pos]
        size = (0, 1, 2, 4)[prefix & 3]
        tag, kind = prefix & 0xfc, prefix & 12
        require(prefix != 0xfe and kind != 12 and pos+size < len(raw), 'truncated or unsupported HID item')
        signed = tag in (0x14, 0x34) or tag in (0x24, 0x44) and globals_.get(tag-16, 0) < 0
        val = int.from_bytes(raw[pos+1:pos+size+1], 'little', signed=signed)
        pos += size+1
        if kind == 4:
            if tag == 0xa4:
                require(not size and len(stack) < 16, 'global push')
                stack.append(globals_.copy())
            elif tag == 0xb4:
                require(not size and stack, 'global pop')
                globals_ = stack.pop()
            else:
                require(tag <= 0x94 and size and (tag != 0x84 or 0 < val < 256), 'global item')
                globals_[tag] = val
            continue
        if kind == 8:
            require(tag in (8, 0x18, 0x28) and size, 'local usage')
            local.append((tag, val))
            continue
        if tag == 0xa0:
            require(size == 1 and depth < 16, 'collection')
            depth += 1
        elif tag == 0xc0:
            require(not size and depth, 'end collection')
            depth -= 1
        else:
            require(tag in (0x80, 0x90, 0xb0) and size and depth, 'main item')
            rid, width, count = (globals_.get(k, 0) for k in (0x84, 0x74, 0x94))
            offset = totals.get((tag, rid), 0)
            require(rid and 0 < width <= 32 and count and offset+width*count <= 32768, 'report field bounds')
            totals[tag, rid] = offset+width*count
            fields.setdefault((tag, rid), []).append((offset, count, width, globals_.get(4), val,
                                                     tuple(local), globals_.get(0x14), globals_.get(0x24)))
        local = []
    require(not (depth or stack or local) and totals and all(v % 8 == 0 for v in totals.values()), 'incomplete descriptor')
    return {pair: 1+bits//8 for pair, bits in totals.items()}, fields


def layout(data):
    require(data.keys() == DEVICES.keys(), 'keyboard and pad required')
    result, items = {}, {}
    for pid, (iid, driver, size, digest) in DEVICES.items():
        raw = data[pid]
        require(len(raw) == size and hashlib.sha256(raw).hexdigest() == digest, 'different Type Cover: '+pid)
        sizes, fields = parse(raw)
        items[iid] = fields
        sizes = {f'{rid:02X}': length for (main, rid), length in sizes.items() if main == 0x80}
        result[pid] = {'iid': iid, 'driver': driver, 'descriptor_bytes': size, 'sha256': digest, 'input_bytes': sizes}
    def span(lo, hi):
        return ((0x18, lo), (0x28, hi))
    def uses(*values):
        return tuple((8, v) for v in values)
    require(items[1][0x80, 1] == [(0, 8, 1, 7, 2, span(224, 231), 0, 1), (8, 22, 8, 7, 0, span(0, 145), 0, 255)] and
            items[1][0x80, 3] == [(0, 1, 16, 12, 0, span(0, 1023), 0, 1023)], 'keyboard or consumer layout')
    require(items[3][0x80, 2] == [(0, 2, 1, 9, 2, span(1, 2), 0, 1), (2, 6, 1, 9, 3, (), 0, 1),
                                   (8, 2, 8, 1, 6, uses(48, 49), -127, 127)], 'relative pointer layout')
    pad = []
    for start in range(0, 200, 40):
        pad.extend([(start, 2, 1, 13, 2, uses(71, 66), 0, 1), (start+2, 1, 3, 13, 2, uses(81), 0, 5),
                    (start+5, 3, 1, 13, 3, (), 0, 5), (start+8, 1, 16, 1, 2, uses(48), 0, 1924),
                    (start+24, 1, 16, 1, 2, uses(49), 0, 1049)])
    pad.extend([(200, 1, 16, 13, 2, uses(86), 0, 65535), (216, 1, 8, 13, 2, uses(84), 0, 127),
                (224, 1, 1, 9, 2, uses(1), 0, 1), (225, 7, 1, 9, 3, (), 0, 1)])
    require(items[3][0x80, 4] == pad and (0x80, 0x81) not in items[3] and
            (0xb0, 0x84) not in items[3] and (0xb0, 0x85) not in items[3], 'five-slot vs hybrid touchpad')
    return {'vendor': '045E', 'devices': result, 'keyboard_slots': 22, 'pad_slots': 5, 'xy_max': [1924, 1049],
            'pad_scan_byte': 26, 'pad_count_byte': 28, 'pad_buttons_byte': 29, 'pad_mode_features_84_85': False,
            'scope': 'Cached Linux HID descriptors; not wire captures, input events, mode negotiation or XNU hardware proof.'}


def audit(*, live=False, record=False):
    require(live or not record, 'record needs a fresh static descriptor check')
    files = {pid: ROOT/'build'/f'cover-{pid}.hid' for pid in DEVICES}
    require(all(not path.is_symlink() and (live and not path.exists() or path.is_file() and
                path.stat().st_size == DEVICES[pid][2] and path.stat().st_nlink == 1) for pid, path in files.items()),
            'need two local cached descriptors; use --surface only for an authorized static read')
    data = fetch() if live else {pid: f.read_bytes() for pid, f in files.items()}
    info = layout(data)
    text = json.dumps(info, indent=2, sort_keys=True)+'\n'
    if live:
        for pid, path in files.items():
            if not path.exists():
                with path.open('xb') as stream:
                    stream.write(data[pid])
            require(not path.is_symlink() and path.read_bytes() == data[pid], 'cached descriptor changed')
    if record:
        EVIDENCE.write_text(text)
    require(EVIDENCE.read_text() == text, 'Type Cover evidence drift')
    return info


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--surface', action='store_true', help='opt in to two static descriptor reads over SSH')
    parser.add_argument('--record', action='store_true')
    args = parser.parse_args()
    print(audit(live=args.surface, record=args.record))
    print('PASS: Denali 22-key array, 5-contact pad and relative pointer descriptor layouts only')
