"""Read-only Denali PCIe6a inventory; only --surface queries the pre-existing SSH alias.

Reads bounded Linux sysfs metadata and live FDT properties. Never opens PCI config,
resourceN, an NVMe namespace, efivarfs, a key, or a controller. No writes or sudo.
"""
import argparse
import inspect
import json
import os
import re
import struct
import subprocess

from r0 import require
from sources import ROOT

EVIDENCE = ROOT/'evidence/surface-pci-live.json'
PORT = '0006:00:00.0'
DRIVE = '0006:01:00.0'
SSH = ('ssh', '-T', '-oBatchMode=yes', '-oConnectTimeout=8', '-oStrictHostKeyChecking=yes', '-oUpdateHostKeys=no',
       '-oForwardAgent=no', '-oClearAllForwardings=yes', '-oControlPath=none', '-oPermitLocalCommand=no',
       'surface', 'python3 -IB -')


def remote(port, drive):
    import json
    import os
    import platform
    from pathlib import Path

    sys = Path('/sys').resolve(strict=True)
    base = sys/'firmware/devicetree/base'

    def bounded(path, limit, *, binary=False, optional=False):
        try:
            parent = path.parent.resolve(strict=True)
            if not parent.is_relative_to(sys) or path.is_symlink():
                raise ValueError('unexpected metadata path')
            with path.open('rb') as file:
                data = file.read(limit+1)
        except FileNotFoundError:
            if optional:
                return None
            raise
        if len(data) > limit:
            raise ValueError('oversized sysfs metadata')
        return data.hex() if binary else data.decode('ascii').strip()

    def link(path):
        if not path.is_symlink():
            return None
        target = path.resolve(strict=True)
        if not target.is_relative_to(sys):
            raise ValueError('unexpected sysfs provider path')
        return target

    # Check the expected machine without reading firmware variables or identifiers.
    if (os.geteuid() == 0 or platform.machine() != 'aarch64' or
            'microsoft,denali-oled' not in bytes.fromhex(bounded(base/'compatible', 512, binary=True)).decode('ascii').split('\0')):
        raise SystemExit('expected non-root Denali AArch64 Linux')
    upstream = link(sys/'bus/pci/devices'/port)
    endpoint = link(sys/'bus/pci/devices'/drive)
    if not upstream or not endpoint or endpoint.parent != upstream or (upstream.name, endpoint.name) != (port, drive):
        raise SystemExit('unexpected PCIe6a parent/endpoint relationship')
    for name, expected in (('vendor', '0x144d'), ('device', '0xa80b'), ('class', '0x010802')):
        if bounded(endpoint/name, 32) != expected:
            raise SystemExit('unexpected Samsung NVMe identity')

    def node(path):
        values = {name: bounded(path/name, 32) for name in ('vendor', 'device', 'class')}
        values['resource'] = bounded(path/'resource', 4096)
        for name in ('dma_mask_bits', 'consistent_dma_mask_bits'):
            values[name] = bounded(path/name, 32, optional=True)
        for name in ('driver', 'iommu', 'iommu_group'):
            target = link(path/name)
            values[name] = target.name if target is not None else None
        return values

    pcie = base/'soc@0/pcie@1bf8000'
    smmu = base/'soc@0/iommu@15400000'
    fields = ('reg', 'reg-names', 'linux,pci-domain', 'bus-range', 'msi-map', 'msi-map-mask', 'dma-coherent',
              'iommu-map', 'iommu-map-mask', 'iommus', 'dma-ranges', 'status')
    result = {'port': node(upstream), 'drive': node(endpoint),
              'pcie': {key: bounded(pcie/key, 512, binary=True, optional=True) for key in fields},
              'smmu': {key: bounded(smmu/key, 128, binary=True, optional=True) for key in ('status', 'reg', '#iommu-cells')}}
    print(json.dumps(result))


def fields(data, word):
    require(type(data) is str and len(data) <= 1024 and not len(data) % (2*word) and
            (data == '' or re.fullmatch('[0-9a-f]+', data)), 'bad FDT value')
    return bytes.fromhex(data)


def words(data):
    return tuple(v for (v,) in struct.iter_unpack('>I', fields(data, 4)))


def stringlist(data):
    raw = fields(data, 1)
    require(raw.endswith(b'\0'), 'missing FDT string terminator')
    names = raw[:-1].decode('ascii').split('\0')
    require(all(re.fullmatch('[a-z0-9,-]+', name) for name in names), 'unknown FDT string encoding')
    return names


def resources(text):
    require(type(text) is str and len(text) <= 4096, 'PCI resource report size')
    rows = []
    for line in text.splitlines():
        require(re.fullmatch(r'0x[0-9a-f]{16} 0x[0-9a-f]{16} 0x[0-9a-f]{16}', line), 'PCI resource line format')
        lo, hi, flags = (int(word, 16) for word in line.split())
        if lo or hi or flags:
            require(flags and lo <= hi < (1 << 64)-1, 'PCI resource interval')
        rows.append((lo, hi, flags))
    require(7 <= len(rows) <= 24, 'PCI resource vector length')
    return rows


def device(obj, drive=False):
    require(type(obj) is dict and obj.keys() == {'vendor', 'device', 'class', 'resource', 'dma_mask_bits', 'consistent_dma_mask_bits',
                           'driver', 'iommu', 'iommu_group'}, 'PCI inventory schema')
    for name, width in (('vendor', 4), ('device', 4), ('class', 6)):
        require(type(obj[name]) is str and re.fullmatch(r'0x[0-9a-f]{'+str(width)+'}', obj[name]), 'PCI identity format')
    require(obj['class'] == ('0x010802' if drive else '0x060400') and
            (not drive or (obj['vendor'], obj['device']) == ('0x144d', '0xa80b')), 'different PCI device')
    rows = resources(obj['resource'])
    for name in ('driver', 'iommu', 'iommu_group'):
        require(obj[name] is None or type(obj[name]) is str and re.fullmatch(r'[\w.-]{1,64}', obj[name], re.ASCII), 'invalid link name')
    widths = {}
    for name in ('dma_mask_bits', 'consistent_dma_mask_bits'):
        v = obj[name]
        require(v is None or type(v) is str and re.fullmatch('[1-9][0-9]?', v) and int(v) <= 64, 'invalid Linux DMA mask width')
        widths[name] = None if v is None else int(v)
    lo, hi, flags = rows[0]
    if drive:
        require(obj['driver'] == 'nvme' and lo and hi >= lo and flags & 0x200 and not flags & 0x100, 'kernel has no memory BAR0 or NVMe binding')
    return rows, widths


def audit(raw):
    require(type(raw) is dict and raw.keys() == {'port', 'drive', 'pcie', 'smmu'}, 'live PCI report schema')
    device(raw['port'])
    drive_bars, widths = device(raw['drive'], True)
    live, iommu = raw['pcie'], raw['smmu']
    require(type(live) is type(iommu) is dict and live.keys() == {'reg', 'reg-names', 'linux,pci-domain', 'bus-range',
                           'msi-map', 'msi-map-mask', 'dma-coherent',
                           'iommu-map', 'iommu-map-mask', 'iommus', 'dma-ranges', 'status'} and
            iommu.keys() == {'status', 'reg', '#iommu-cells'}, 'live FDT property set')
    names = stringlist(live['reg-names'])
    reg = words(live['reg'])
    require(words(live['linux,pci-domain']) == (6,) and live['dma-coherent'] in (None, '') and
            (live['status'] is None or stringlist(live['status']) == ['okay']) and
            len(set(names)) == len(names) == len(reg)//4 and not len(reg)%4 and
            {'dbi', 'elbi', 'atu', 'config'} <= set(names), 'live board resource types or PCIe6a domain')
    buses = words(live['bus-range'])
    require(len(buses) == 2 and buses[0] == 0 and 1 <= buses[1] <= 255, 'missing root or endpoint bus')
    lengths = {}
    for i, name in enumerate(names):
        hi, lo, shi, slo = reg[4*i:4*i+4]
        base, size = hi << 32 | lo, shi << 32 | slo
        require(0 < size < (1 << 64)-base, 'invalid live PCI resource')
        lengths[name] = size
    require(lengths['config'] == 1 << 20 and words(iommu['reg']) == (0, 0x15400000, 0, 0x80000) and
            words(iommu['#iommu-cells']) == (1,), 'PCIe6a or SMMU live geometry differs from pinned source')
    status = stringlist(iommu['status'])
    require(status in (['reserved'], ['disabled'], ['okay']), 'unknown SMMU status')
    for name in ('msi-map', 'msi-map-mask', 'iommu-map', 'iommu-map-mask', 'iommus', 'dma-ranges'):
        if live[name] is not None:
            words(live[name])
    return {'scope': 'Linux cached metadata; not a firmware observation, device DMA mapping or permission to take over.',
            'endpoint_bound_to_linux_nvme': True, 'root_port_matches_sp11_ids':
            (raw['port']['vendor'], raw['port']['device']) == ('0x17cb', '0x0111'), 'logical_domain': 6,
            'linux_bar0_bytes': drive_bars[0][1]-drive_bars[0][0]+1,
            'linux_bar0_memory64_flag': bool(drive_bars[0][2] & 0x100000), 'resources_bytes': lengths,
            'iommu_link_visible': raw['drive']['iommu'] is not None, 'iommu_group_visible': raw['drive']['iommu_group'] is not None,
            'smmu_status': status[0], 'linux_dma_coherent': live['dma-coherent'] == '',
            'iommu_map_present': live['iommu-map'] is not None, 'dma_ranges_present': live['dma-ranges'] is not None,
            'mask_widths': widths, 'firmware_ownership_known': False, 'stream_binding_verified': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--surface', action='store_true')
    parser.add_argument('--record', action='store_true')
    args = parser.parse_args()
    require(os.geteuid() != 0 and EVIDENCE.resolve() == EVIDENCE and (not args.record or args.surface and
            not os.path.lexists(EVIDENCE)), 'non-root; record only a new explicit live run')
    if not args.surface:
        require(EVIDENCE.is_file(), 'no recorded PCI inventory; --surface explicitly requests the read-only capture')
        print(EVIDENCE.read_text(), end='')
        return
    os.umask(0o077)
    program = inspect.getsource(remote)+f'\nremote({PORT!r}, {DRIVE!r})\n'
    try:
        reply = subprocess.run(SSH, input=program.encode(), stdout=subprocess.PIPE, timeout=22, check=True).stdout
    except subprocess.CalledProcessError as exc:
        raise SystemExit(f'Surface PCI inventory not collected (SSH exited {exc.returncode}); no evidence written') from None
    except subprocess.TimeoutExpired:
        raise SystemExit('Surface PCI inventory timed out; no evidence written') from None
    require(0 < len(reply) <= 16384, 'invalid remote metadata report length')
    result = (json.dumps(audit(json.loads(reply)), indent=2, sort_keys=True)+'\n').encode()
    if args.record:
        with EVIDENCE.open('xb') as file:
            file.write(result)
            file.flush()
            os.fsync(file.fileno())
    elif EVIDENCE.exists():
        require(EVIDENCE.read_bytes() == result, 'PCI live summary drift')
    print(result.decode(), end='')


if __name__ == '__main__':
    main()
