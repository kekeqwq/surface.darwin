"""Inventory the Apple-created disk without attaching it, changing a volume, or booting it.

GPT geometry is in source sectors. Byte offsets are used for every later copy,
including when the target has a different sector size. Filesystem offsets follow
Apple File System Reference, 2020-06-22. This is not a boot or seal verification.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
from uuid import UUID
import zlib

import apfs_checkpoint as ck
import os_catalog
from denali_26c91_apple import WORK, CAPACITY, DIGEST, BUILD, VERSION, completed, private, new_record
from denali_26c91_ipsw import sha, SIZE
from denali_protection_evidence import record
from r0 import require
from sources import ROOT
import volume_seal as tree

PAGE = ck.PAGE
MIB = 1 << 20
GUID = {
    'iSC': UUID('69646961-6700-11aa-aa11-00306543ecac'),
    'APFS': UUID('7c3457ef-0000-11aa-aa11-00306543ecac'),
    'Recovery': UUID('52637672-7900-11aa-aa11-00306543ecac'),
}
ROLES = {0: 'None', 1: 'System', 2: 'User', 4: 'Recovery', 8: 'VM', 16: 'Preboot',
         32: 'Installer', 64: 'Data', 128: 'Baseband', 192: 'Update', 256: 'xART', 320: 'Hardware'}
EVIDENCE = ROOT/'evidence/denali-26c91-apple.json'
ZERO = bytes(16)


def exact(fd, start, length):
    require(0 <= start < CAPACITY and 0 < length <= min(1 << 20, CAPACITY-start), 'source extent')
    data = os.pread(fd, length, start)
    require(len(data) == length, 'short source read')
    return data


def gpt(fd):
    mbr = exact(fd, 0, 512)
    require(mbr[-2:] == b'\x55\xaa' and mbr[450] == 0xee and not any(mbr[462:510]),
            'missing protective MBR or hybrid disk')
    sectors = [s for s in (512, 4096) if exact(fd, s, 8) == b'EFI PART']
    require(len(sectors) == 1, 'missing or ambiguous GPT')
    sector = sectors[0]
    last = CAPACITY // sector - 1
    require(struct.unpack_from('<II', mbr, 454) == (1, last), 'protective MBR bounds')

    def read_header(current, other):
        raw = exact(fd, sector*current, sector)
        rev, size, crc, reserved, here, far, first, final, guid, table, count, stride, digest = \
            struct.unpack_from('<IIIIQQQQ16sQIII', raw, 8)
        require(raw[:8] == b'EFI PART' and (rev, size, reserved, here, far) == (0x10000, 92, 0, current, other)
                and not any(raw[size:]) and guid != ZERO and 0 < first <= final < last
                and zlib.crc32(raw[:16]+bytes(4)+raw[20:size]) == crc, 'GPT header or CRC')
        require(3 <= count <= 4096 and stride == 128, 'unsupported GPT format')
        length = count*stride
        blocks = (length+sector-1)//sector
        require(2+blocks <= first and final < last-blocks and
                table == (2 if current == 1 else last-blocks), 'bad table location')
        rows = exact(fd, table*sector, length)
        require(zlib.crc32(rows) == digest, 'GPT array CRC')
        return first, final, guid, rows

    header = read_header(1, last)
    require(header == read_header(last, 1), 'primary and backup GPT disagree')
    first, final, disk_id, rows = header
    seen = {disk_id, ZERO}
    partitions = {}
    for i, (label, kind) in enumerate(GUID.items()):
        raw = rows[128*i:128*(i+1)]
        code, ident, a, b, attrs = struct.unpack_from('<16s16sQQQ', raw)
        require(code == kind.bytes_le and ident not in seen and first <= a <= b <= final
                and not (a*sector % PAGE) and not ((b+1)*sector % PAGE), 'wrong source partition '+label)
        seen.add(ident)
        partitions[label] = {'number': i+1, 'offset': a*sector, 'length': (b+1-a)*sector,
                             'attributes': attrs, 'uuid': str(UUID(bytes_le=ident))}
        first = b+1
    require(not any(rows[128*len(GUID):]) and partitions['iSC']['length'] == 500*MIB
            and partitions['APFS']['length'] > 64*(1 << 30), 'unexpected installed disk layout')
    return sector, partitions


def preboot_folders(read, nx, page, blocks):
    """Read only directory records. Resolve the boot group from the installed disk itself."""
    require(not tree.u64(page, 56) & 0x20, 'unexpected sealed Preboot')
    mapping = tree.omap(read, tree.u64(page, 128), nx.xid, blocks)
    folders = set()
    for key, value in os_catalog.walk(read, tree.u64(page, 136), nx.xid, mapping):
        if os_catalog.split(key) != (2, 9):
            continue
        require(len(key) >= 14 and len(value) >= 18 and struct.unpack_from('<I', key, 8)[0] & 1023 == len(key)-12,
                'bad Preboot name')
        if value[16] & 15 == 4:
            name = os_catalog.name(key[12:])
            if re.fullmatch('[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}', name):
                require(name.lower() not in folders, 'ambiguous Preboot directory')
                folders.add(name.lower())
    return folders


def installed_checkpoint(read, blocks):
    """Block zero locates the rings. Select the newest unambiguous descriptor.

    A stale block zero can still name an intact older checkpoint. Never promote
    that checkpoint if a newer one fails validation.
    """
    anchor = ck.parse_nx(read(0), blocks)
    base, count = anchor.descriptors[:2]
    versions = {}
    for block in range(base, base+count):
        page = read(block)
        if page[32:36] != b'NXSB':
            continue
        oid, xid, kind, subtype = ck.header(page)
        require((oid, kind, subtype) == (1, ck.NXSB, 0) and xid and xid not in versions and
                page[72:88] == anchor.identity, 'ambiguous installed checkpoint')
        versions[xid] = block
    require(versions and max(versions) >= anchor.xid, 'no current installed checkpoint')
    last = versions[max(versions)]
    nx = ck.parse_nx(read(last), blocks)
    require(nx.descriptors[:2] == anchor.descriptors[:2] and nx.data[:2] == anchor.data[:2] and
            ck.active(nx.descriptors)[-1] == last and (nx.xid != anchor.xid or nx == anchor),
            'inconsistent installed checkpoint rings')
    ck.checkpoint_objects(read, blocks, nx)
    return nx


def container(fd, source, *, main_disk=False):
    begin, size = source['offset'], source['length']
    blocks = size//PAGE

    def read(block):
        require(0 <= block < blocks, 'outside source APFS partition')
        return exact(fd, begin + block*PAGE, PAGE)

    initial = read(0)
    nx = installed_checkpoint(read, blocks)

    def main(block):
        require(block and not ck.inside(block, nx.descriptors) and not ck.inside(block, nx.data),
                'volume metadata inside a checkpoint ring')
        return read(block)

    objects = tree.omap(main, nx.omap, nx.xid, blocks)
    require(set(nx.fs_oids) == set(objects), 'active APFS slots differ from container map')
    identities = {ZERO, nx.identity}
    volumes = []
    folders = set()
    for oid in nx.fs_oids:
        page = tree.mapped(main, objects, oid, 13)
        ident = page[240:256]
        require(page[32:36] == b'APSB' and ident not in identities, 'volume identity')
        identities.add(ident)
        flags = struct.unpack_from('<H', page, 964)[0]
        role = ROLES.get(flags, f'role-{flags:04x}')
        if main_disk and role == 'Preboot':
            folders = preboot_folders(main, nx, page, blocks)
        volumes.append({'role': role, 'volume': str(UUID(bytes=ident)),
                        'group': str(UUID(bytes=page[1008:1024])),
                        'sealed_flag': bool(tree.u64(page, 56) & 0x20),
                        'integrity_object': bool(tree.u64(page, 1024)), 'snapshots': tree.u64(page, 216)})
    if main_disk:
        require(one(volumes, 'System')['group'] in folders, 'missing System/Data group directory in Preboot')
    return {'container': str(UUID(bytes=nx.identity)), 'checkpoint': nx.xid, 'blocks': blocks,
            'block0_sha256': hashlib.sha256(initial).hexdigest(), 'volumes': volumes}


def one(volumes, role):
    found = [v for v in volumes if v['role'] == role]
    require(len(found) == 1, 'missing or ambiguous '+role)
    return found[0]


def qualify(parts):
    ids = []
    for p in parts.values():
        ids.extend([p['uuid'], p['container'], *(v['volume'] for v in p['volumes'])])
    require(len(set(ids)) == len(ids), 'duplicate installed identities')
    main = parts['APFS']['volumes']
    system, data, preboot = [one(main, role) for role in ('System', 'Data', 'Preboot')]
    require(system['group'] == data['group'] and UUID(system['group']).int and
            system['volume'] != data['volume'] and preboot['volume'] != system['volume'],
            'System/Data pairing')
    require(system['snapshots'] and system['sealed_flag'] and system['integrity_object'],
            'System has no declared sealed snapshot')
    for role in ('Preboot', 'xART', 'Hardware'):
        one(parts['iSC']['volumes'], role)
    one(parts['Recovery']['volumes'], 'Recovery')


def source_ranges(parts):
    """Input extents only. Surface partition locations cannot be inferred before Disk Utility runs."""
    field = ROOT/'evidence/denali-ssd-gpt-live.json'
    require(sha(field) == '0a8bf66d44a46eea5fb4d456d699be23ff26a400014590daa25ec4f8433f4cd1',
            'other Surface geometry')
    device = json.loads(field.read_bytes())
    sector = device['sector_bytes']
    require(sector == 512 and device['primary_backup_match'] and device['passes'] == 2, 'source geometry')
    ranges = {}
    for label in ('APFS', 'iSC'):
        p = parts[label]
        start, length = p['offset'], p['length']
        slack = MIB if label == 'iSC' else 0
        require(start % sector == length % sector == 0 and 0 < start < start+length <= CAPACITY,
                'unaligned source')
        ranges[label] = {'source_offset_bytes': start, 'copy_bytes': length,
                         'minimum_destination_sectors': (length+slack)//sector,
                         'reserved_tail_sectors': slack//sector}
    # The old ESP, Linux partition and any later Apple partition have no assigned destination here.
    return {'sector_bytes': sector, 'windows': ranges, 'target_lba_assigned': False,
            'old_table_is_a_destination': False, 'source_recovery_excluded_from_copy': True}


def folder(name):
    require(re.fullmatch(r'apple-[a-z0-9_]{8}', name), 'select the private installer output')
    return WORK/name


def inventory(directory):
    image = completed(directory)
    before = private(image)
    require(private(directory/'installation.json').st_size < 16384, 'bad installer receipt')
    install = json.loads((directory/'installation.json').read_bytes())
    require((install['installer'], install['version'], install['build'], install['ipsw_sha256'],
             install['logical_bytes']) == ('VZMacOSInstaller', VERSION, BUILD, DIGEST, CAPACITY)
            and not install['post_install_boot_requested'] and not install['physical_target_attached'],
            'not the pinned Apple installation')
    with image.open('rb') as f:
        require(os.path.samestat(before, os.fstat(f.fileno())), 'different source file')
        sector, parts = gpt(f.fileno())
        print('Validated both GPT copies, sector size', sector, flush=True)
        for label, p in parts.items():
            p.update(container(f.fileno(), p, main_disk=label == 'APFS'))
            print(label, p['length'], [v['role'] for v in p['volumes']], flush=True)
    after = private(image)
    require(os.path.samestat(before, after) and before.st_mtime_ns == after.st_mtime_ns, 'changed source')
    qualify(parts)
    return {'sector_bytes': sector, 'image_mtime_ns': after.st_mtime_ns,
            'installation_sha256': sha(directory/'installation.json'), 'partitions': parts,
            'yoga_source': source_ranges(parts)}


def publish(directory):
    result = inventory(directory)
    path = directory/'source-layout.json'
    if path.exists():
        require(json.loads(path.read_bytes()) == result, 'different private source')
    else:
        new_record(path, result)
    # No container or volume identifiers, Apple auxiliary storage, or installed data in evidence.
    safe = {}
    for label, p in result['partitions'].items():
        safe[label] = {k: p[k] for k in ('number', 'length', 'offset', 'blocks')}
        safe[label]['volumes'] = [{k: v[k] for k in ('role', 'sealed_flag', 'integrity_object', 'snapshots')}
                                  for v in p['volumes']]
    record(EVIDENCE, {'installer': 'VZMacOSInstaller', 'build': BUILD, 'version': VERSION,
                      'ipsw_bytes': SIZE, 'ipsw_sha256': DIGEST, 'disk_bytes': CAPACITY,
                      'sector_bytes': result['sector_bytes'], 'gpt_pair_matches': True, 'partitions': safe,
                      'yoga_source': result['yoga_source'],
                      'system_and_data_paired': True, 'preboot_group_directory_verified': True,
                      'surface_write': False, 'surface_boot': False,
                      'system_seal_verified': False, 'installer_ui_observed': False,
                      'sources': {f.name: sha(f) for f in
                                  (Path(__file__), ROOT/'tools/denali_26c91_apple.m',
                                   ROOT/'tools/denali_26c91_apple.py', ROOT/'tools/denali_26c91_ipsw.py')}})


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', help='name printed by the installer under build/yoga-26C91')
    args = parser.parse_args()
    os.umask(0o077)
    publish(folder(args.directory))
