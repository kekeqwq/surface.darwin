"""Read-only evidence that the current first firmware entry names the Linux-seen internal ESP.

This never opens an ESP filesystem or a block device and does not establish a cold boot.
Use the explicit verified SSH endpoint; there is no automatic discovery or key acceptance.
"""
import argparse
import inspect
import json
import re
import struct
import subprocess
from uuid import UUID

from boot_default import Destination
from r0 import require
from surface_pci import DRIVE, SSH

ESP = 'c12a7328-f81f-11d2-ba4b-00a0c93ec93b'
TRACKED = ('SecureBoot', 'SetupMode', 'BootOrder', 'BootCurrent', 'BootNext')
PATH = r'\efi\denali\unixnu.efi'


def remote(drive, esp_type, tracked):
    import json
    import os
    import re
    import stat
    import subprocess
    from pathlib import Path

    def get(path, limit, optional=False):
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        except FileNotFoundError:
            if optional:
                return None
            raise
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ValueError('unexpected metadata file type')
            data = os.read(fd, limit+1)
            if not 0 < len(data) <= limit:
                raise ValueError('metadata length out of bounds')
            return data
        finally:
            os.close(fd)

    sys = Path('/sys')
    compat = get(sys/'firmware/devicetree/base/compatible', 512)
    if os.geteuid() == 0 or os.uname().machine != 'aarch64' or b'microsoft,denali-oled' not in compat.split(b'\0'):
        raise ValueError('wrong system for this metadata capture')
    upstream = (sys/'bus/pci/devices'/drive).resolve(strict=True)
    if not upstream.is_relative_to(sys/'devices') or upstream.name != drive or any(
        get(upstream/name, 24).strip() != expected for name, expected in (('vendor', b'0x144d'), ('device', b'0xa80b'))
    ):
        raise ValueError('wrong NVMe controller')
    efivars = sys/'firmware/efi/efivars'
    guid = '8be4df61-93ca-11d2-aa0d-00e098032b8c'

    def var(name, limit=132):
        raw = get(efivars/(name+'-'+guid), limit, optional=True)
        return None if raw is None else raw.hex()

    values = {name: var(name) for name in tracked}
    order = bytes.fromhex(values['BootOrder'])
    if len(order) < 6:
        raise ValueError('missing persistent order')
    first_name = 'Boot'+f'{int.from_bytes(order[4:6], "little"):04X}'
    first = var(first_name, 4100)
    table = []
    links = list((sys/'class/block').iterdir())
    if len(links) > 256:
        raise ValueError('too many sysfs block metadata entries')
    for link in links:
        if not re.fullmatch(r'nvme[0-9]+n[0-9]+p[0-9]+', link.name):
            continue
        part = link.resolve(strict=True)
        if not part.is_relative_to(upstream):
            continue
        # Query cached udev properties for this sysfs partition, not blkid or a device node.
        raw = subprocess.check_output(['udevadm', 'info', '--query=property', '--path='+str(part)], timeout=4)
        props = dict(line.split('=', 1) for line in raw.decode('utf-8').splitlines() if '=' in line)
        if props.get('ID_PART_ENTRY_TYPE', '').lower() != esp_type:
            continue
        def number(path):
            text = get(path, 32).strip()
            if not text.isdigit():
                raise ValueError('non-numeric Linux partition geometry')
            return int(text)
        if props.get('ID_PART_ENTRY_SCHEME') != 'gpt' or number(part.parent/'queue/logical_block_size') != 512:
            raise ValueError('unexpected partition scheme or sector size')
        table.append([props.get('ID_PART_ENTRY_UUID', '').lower(), number(part/'partition'), number(part/'start'), number(part/'size')])
    if values != {name: var(name) for name in tracked} or first != var(first_name, 4100):
        raise ValueError('firmware metadata changed during capture')
    print(json.dumps({'variables': values, 'first': first, 'internal_esps': table}))


def raw(hexadecimal, maximum):
    require(type(hexadecimal) is str and 10 <= len(hexadecimal) <= 2*maximum and not len(hexadecimal)%2 and
            re.fullmatch('[0-9a-f]+', hexadecimal), 'bad EFI variable bytes')
    data = bytes.fromhex(hexadecimal)
    return struct.unpack_from('<I', data)[0], data[4:]


def parse_option(data):
    require(8 <= len(data) <= 4096, 'bad load option length')
    attributes, length = struct.unpack_from('<IH', data)
    end = next((i+2 for i in range(6, len(data)-1, 2) if data[i:i+2] == b'\0\0'), 0)
    require(end > 6 and 4 <= length <= len(data)-end, 'malformed load option description or path')
    path = data[end:end+length]
    nodes = []
    while path:
        require(len(path) >= 4 and len(nodes) < 32, 'malformed device path')
        typ, sub, size = struct.unpack_from('<BBH', path)
        require(4 <= size <= len(path), 'device node length')
        nodes.append((typ, sub, path[:size]))
        path = path[size:]
    require(nodes[-1] == (0x7f, 0xff, b'\x7f\xff\x04\x00') and all(t != 0x7f for t, _, _ in nodes[:-1]),
            'unsupported multi-instance or incomplete device path')
    disks = [b for t, s, b in nodes if (t, s) == (4, 1)]
    files = [b[4:] for t, s, b in nodes if (t, s) == (4, 4)]
    if len(disks) != 1 or len(files) != 1:
        return attributes, None, False, False
    d, file = disks[0], files[0]
    require(len(d) == 42 and len(file)%2 == 0 and file.endswith(b'\0\0'), 'malformed GPT HD or File node')
    if d[-2:] != b'\x02\x02':
        return attributes, None, False, False
    number, start, size, guid = struct.unpack_from('<IQQ16s', d, 4)
    target = Destination(guid, number, start, size)
    target.check()
    name = file[:-2].decode('utf-16-le')
    require('\0' not in name, 'embedded NUL in EFI filename')
    short = [(t, s) for t, s, _ in nodes] == [(4, 1), (4, 4), (0x7f, 0xff)] and not data[end+length:]
    return attributes, target, name.casefold() == PATH, short


def audit(report):
    require(type(report) is dict and report.keys() == {'variables', 'first', 'internal_esps'}, 'bad metadata schema')
    v = report['variables']
    require(type(v) is dict and set(v) == set(TRACKED), 'missing explicitly observed EFI variables')
    attr, order = raw(v['BootOrder'], 132)
    require(attr == 7 and len(order)%2 == 0, 'persistent BootOrder attributes or contents')
    ids = tuple(u for (u,) in struct.iter_unpack('<H', order))
    require(ids and len(set(ids)) == len(ids), 'bad persistent BootOrder entries')

    def mode(name):
        attr, value = raw(v[name], 5)
        require(attr == 6 and value in (b'\0', b'\1'), 'invalid SecureBoot/SetupMode value')
        return bool(value[0])

    active = raw(v['BootCurrent'], 6) if v['BootCurrent'] is not None else None
    pending = raw(v['BootNext'], 6) if v['BootNext'] is not None else None
    require((active is None or active[0] == 6 and len(active[1]) == 2) and
            (pending is None or pending[0] == 7 and len(pending[1]) == 2), 'unexpected BootCurrent/BootNext attributes')
    flag, binary = raw(report['first'], 4100)
    require(flag == 7, 'first load option not a persistent EFI variable')
    attributes, target, candidate_file, short_only = parse_option(binary)
    esps = report['internal_esps']
    require(type(esps) is list and len(esps) == 1 and type(esps[0]) is list and len(esps[0]) == 4,
            'no unique cached ESP on the expected internal controller')
    guid, number, start, blocks = esps[0]
    internal = Destination(UUID(guid).bytes_le, number, start, blocks)
    internal.check()
    return {'secure_boot_enabled': mode('SecureBoot'), 'setup_mode': mode('SetupMode'), 'boot_next_present': pending is not None,
            'order_entries': len(ids), 'boot_current_matches_first': None if active is None else active[1] == order[:2],
            'first_active': bool(attributes & 1), 'first_matches_internal_esp_geometry': target == internal,
            'first_names_candidate_loader': candidate_file, 'first_exact_short_path_only': short_only,
            'loader_bytes_verified': False, 'cold_boot_proven': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('endpoint', help='explicit existing SSH user@host; strict host-key verification')
    args = parser.parse_args()
    require(re.fullmatch(r'[a-z_][a-z0-9_-]*@[a-zA-Z0-9][a-zA-Z0-9.-]*', args.endpoint), 'bad single SSH endpoint')
    script = inspect.getsource(remote)+f'\nremote({DRIVE!r}, {ESP!r}, {TRACKED!r})\n'
    output = subprocess.run((*SSH[:-2], args.endpoint, SSH[-1]), input=script.encode(), stdout=subprocess.PIPE,
                            timeout=26, check=True).stdout
    require(0 < len(output) <= 16384, 'remote metadata length')
    print(json.dumps(audit(json.loads(output)), indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
