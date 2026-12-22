"""macOS host persistence test on a new, private APFS disk image only."""
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import stat
import subprocess
import tempfile

from r0 import require
from sources import ROOT

H, D = '/usr/bin/hdiutil', '/usr/sbin/diskutil'
NAMES = {'S': 'DenaliFixtureSystem', 'D': 'DenaliFixtureData',
         'B': 'DenaliFixturePreboot', 'R': 'DenaliFixtureRecovery'}
ROLES = {'S': 'System', 'D': 'Data', 'B': 'Preboot', 'R': 'Recovery'}


def run(*args):
    return subprocess.check_output(args, timeout=60)


def plist(*args):
    return plistlib.loads(run(*args))


def attached(image):
    matches = [item for item in plist(H, 'info', '-plist')['images'] if item['image-path'] == str(image)]
    require(len(matches) == 1 and matches[0]['owner-uid'] == os.getuid(), 'wrong private disk image')
    item = matches[0]
    nodes = {e['dev-entry'].removeprefix('/dev/'): e for e in item['system-entities']}
    disk, = [n for n, e in nodes.items() if e['content-hint'] == 'GUID_partition_scheme']
    require(re.fullmatch(r'disk\d+', disk) is not None, 'not a whole image disk')
    info = plist(D, 'info', '-plist', disk)
    require(info['DeviceIdentifier'] == disk and info['VirtualOrPhysical'] == 'Virtual' and
            info['BusProtocol'] == 'Disk Image' and not info['Internal'] and info['WholeDisk'], 'not a virtual disk image')
    store, = [n for n, e in nodes.items() if e['content-hint'] == '7C3457EF-0000-11AA-AA11-00306543ECAC']
    ref, = [n for n, e in nodes.items() if e['content-hint'] == 'EF57347C-0000-11AA-AA11-00306543ECAC']
    container, = plist(D, 'apfs', 'list', '-plist', ref)['Containers']
    require(store.startswith(disk+'s') and container['ContainerReference'] == ref and
            [s['DeviceIdentifier'] for s in container['PhysicalStores']] == [store] and
            all(v['DeviceIdentifier'] in nodes and v['DeviceIdentifier'].startswith(ref+'s')
                for v in container['Volumes']), 'image APFS ownership mismatch')
    return disk, ref, container, item['writeable']


def volume(container, role):
    result, = [v for v in container['Volumes'] if v['Name'] == NAMES[role]]
    require(result['Roles'] == [ROLES[role]], 'wrong volume role')
    return result


def group_identity(group, ids):
    members = group['Volumes']
    require(len(members) == 2 and {v['Role']: v['DiskUUID'] for v in members} ==
            {'System': ids['S'], 'Data': ids['D']}, 'wrong System/Data group members')
    return group['APFSVolumeGroupUUID']


def inventory(image, *, grouped):
    _, ref, c, _ = attached(image)
    group_container, = plist(D, 'apfs', 'listVolumeGroups', '-plist', ref)['Containers']
    ids = {role: volume(c, role)['APFSVolumeUUID'] for role in NAMES}
    require(len(c['Volumes']) == 4 and len(set(ids.values())) == 4 and
            group_container['ContainerReference'] == ref and
            group_container['APFSContainerUUID'] == c['APFSContainerUUID'] and
            len(group_container['VolumeGroups']) == int(grouped), 'wrong four-role APFS inventory')
    group = group_identity(group_container['VolumeGroups'][0], ids) if grouped else None
    return {'container': c['APFSContainerUUID'], 'volumes': ids, 'group': group}


def mount_data(image, *, readonly):
    _, _, c, writable = attached(image)
    dev = volume(c, 'D')['DeviceIdentifier']
    require(writable != readonly, 'wrong disk image write mode')
    run(D, 'mount', *(['readOnly'] if readonly else []), dev)
    info = plist(D, 'info', '-plist', dev)
    mount = Path(info['MountPoint'])
    require(info['DeviceIdentifier'] == dev and info['VolumeUUID'] == volume(c, 'D')['APFSVolumeUUID'] and
            mount.parent == Path('/Volumes') and mount.name.startswith(NAMES['D']) and
            mount.resolve() == mount and mount.is_mount() and
            bool(os.statvfs(mount).f_flag & os.ST_RDONLY) == readonly, 'unexpected Data mount')
    return mount


def detach(image):
    # If attach succeeded but inventory failed, identify only the backing image.
    rows = [i for i in plist(H, 'info', '-plist')['images'] if i['image-path'] == str(image)]
    if not rows:
        return
    row, = rows
    require(row['owner-uid'] == os.getuid(), 'not our disk image')
    disk, = [e['dev-entry'] for e in row['system-entities'] if e['content-hint'] == 'GUID_partition_scheme']
    require(re.fullmatch(r'/dev/disk\d+', disk) is not None, 'invalid image disk')
    run(H, 'detach', disk)


def seed_inventory(root):
    """Read exactly the synthetic seed namespace without following links."""
    require(root.is_dir() and root.resolve(strict=True) == root, 'invalid seed tree root')
    rows = []
    for parent, dirs, files in os.walk(root, followlinks=False):
        for name in dirs + files:
            entry = Path(parent)/name
            rel = entry.relative_to(root).as_posix()
            meta = entry.lstat()
            if stat.S_ISLNK(meta.st_mode):
                kind, detail = 'link', os.readlink(entry)
            elif stat.S_ISDIR(meta.st_mode):
                kind, detail = 'dir', ''
            else:
                require(stat.S_ISREG(meta.st_mode) and meta.st_size == 0, 'not an empty synthetic seed file')
                kind, detail = 'empty', ''
            rows.append((rel, kind, detail))
    return sorted(rows)


def seed_summary(rows):
    return {'names': len(rows), 'kinds': {k: sum(row[1] == k for row in rows) for k in ('dir', 'empty', 'link')},
            'namespace_sha256': hashlib.sha256(json.dumps(rows, ensure_ascii=True, separators=(',', ':')).encode('ascii')).hexdigest()}


def main():
    require(os.geteuid() != 0 and os.sys.argv[1:] in ([], ['--grouped'], ['--grouped', '--seed']),
            'non-root; optional --grouped [--seed], no input device or path')
    grouped = '--grouped' in os.sys.argv[1:]
    seed = ROOT/'build/data-seed' if '--seed' in os.sys.argv[1:] else None
    expected_seed = seed_inventory(seed) if seed is not None else None
    if expected_seed is not None:
        require(len(expected_seed) == 9722, 'synthetic seed name-count drift')
    os.umask(0o077)
    work = Path(tempfile.mkdtemp(prefix='install-data-host-', dir=ROOT/'build')).resolve()
    print(work, flush=True)
    image = work/'DenaliData.sparseimage'
    require(not image.exists(), 'exclusive APFS image')
    run(H, 'create', '-size', '4g', '-type', 'SPARSE', '-layout', 'GPTSPUD', '-fs', 'APFS',
        '-volname', 'DenaliFixtureBase', '-nospotlight', str(image))
    data = hashlib.shake_256(b'Denali synthetic Data persistence testcase').digest(65537)
    try:
        run(H, 'attach', '-plist', '-nomount', str(image))
        for role in ('D', 'S', 'B', 'R'):
            _, ref, c, writable = attached(image)
            require(writable, 'not a writable private fixture')
            sibling = ['-sibling', volume(c, 'D')['DeviceIdentifier']] if grouped and role == 'S' else []
            run(D, 'apfs', 'addVolume', ref, 'APFS', NAMES[role], '-role', role, *sibling, '-nomount')
        _, _, c, _ = attached(image)
        base, = [v for v in c['Volumes'] if v['Name'] == 'DenaliFixtureBase' and v['Roles'] == []]
        run(D, 'apfs', 'deleteVolume', base['DeviceIdentifier'])
        first = inventory(image, grouped=grouped)
        data_mount = mount_data(image, readonly=False)
        path = data_mount/'denali-transaction.bin'
        if seed is not None:
            target = data_mount/'denali-seed-fixture'
            require(not target.exists() and not target.is_symlink(), 'seed destination already exists')
            shutil.copytree(seed, target, symlinks=True, copy_function=shutil.copyfile)
            require(seed_inventory(seed) == expected_seed == seed_inventory(target), 'seed copy differs')
        with path.open('xb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        path.chmod(0o600)
        detach(image)
        run(H, 'attach', '-plist', '-nomount', '-readonly', str(image))
        require(inventory(image, grouped=grouped) == first, 'APFS roles, UUIDs or volume group changed over detach')
        data_mount = mount_data(image, readonly=True)
        path = data_mount/path.name
        require(path.read_bytes() == data and path.stat().st_mode & 0o777 == 0o600, 'Data readback mismatch')
        if seed is not None:
            require(seed_inventory(data_mount/'denali-seed-fixture') == expected_seed, 'seed persisted namespace differs')
        report = {'scope': 'macOS host APFS on private synthetic image; no XNU port, seal, system root or union mount',
                  'role_labels': list(ROLES.values()), 'system_data_group_matched': grouped, 'detach_readonly_reattach': True,
                  'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest(), 'mode': '0600', 'install_ready': False}
        if expected_seed is not None:
            report['synthetic_seed_readback'] = seed_summary(expected_seed)
    finally:
        detach(image)
    (work/'verified.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
