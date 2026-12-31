"""Rehearse or stage the pinned CPU0 timer candidate on the known Denali USB only."""
import argparse
import json
import os
from pathlib import Path
import plistlib
import shutil
import stat
import subprocess
import tempfile

from r0 import require, sha
from sources import ROOT

ACTIVE = 'EFI/UniXNU/unixnu.toml'
BACKUP = 'EFI/UniXNU/unixnu.before-clear.toml'
PENDING = 'EFI/UniXNU/unixnu.wake-new.toml'
NEW = {ACTIVE, *('EFI/UniXNU/Payloads/'+name for name in
                 ('ClearMarker.efi', 'timer-clear.macho', 'timer-clear.macho.adt'))}
VOLUME = 'DENALIP2'
MOUNT = Path('/Volumes')/VOLUME
SIZE = 30765219840
UUID = '26DAAD03-FA85-3B91-8017-5CDD1C7624DD'


def load(rel):
    return json.loads((ROOT/rel).read_text())


def inputs():
    evidence = load('evidence/denali-timer-clear-tcg.json')
    require(evidence.get('status') == 'tcg_verified_v2', 'retired clear probe: wrong ICPENDR0 offset')
    bundle = ROOT/evidence['field_bundle']
    manifest = load(bundle/'verified.json')
    overlay = bundle/'overlay'
    previous = load(load('evidence/denali-timer-wake-usb.json')['receipt'])
    old, new = previous['read_only_remount_sha256'], manifest['files']
    require(previous['volume_uuid'] == UUID and previous['ejected'] and len(old) == 27 and
            set(new) == NEW and set(new) & set(old) == {ACTIVE} and old[ACTIVE] == manifest['prior_menu_sha256'] and
            sha(bundle/manifest['rollback']) == old[ACTIVE], 'wrong probe/wake readback inputs')
    verify(overlay, new, overlay.stat().st_dev)
    return bundle, overlay, old, new


def verify(root, records, dev):
    for name, digest in records.items():
        f = root/name
        st = f.lstat()
        require(f.resolve(strict=True) == f and st.st_dev == dev and stat.S_ISREG(st.st_mode) and sha(f) == digest,
                f'wrong or redirected file: {name}')


def preflight(root, dev, old, new):
    verify(root, old, dev)
    for rel in set(new) - {ACTIVE} | {BACKUP, PENDING}:
        require(not os.path.lexists(root/rel), f'expected unused deployment path: {rel}')


def put(root, dev, rel, data):
    f = root/rel
    require(root.stat().st_dev == f.parent.stat().st_dev == dev and f.parent.resolve(strict=True) == f.parent,
            'target changed before write')
    with f.open('xb') as out:
        out.write(data)
        out.flush()
        os.fsync(out.fileno())


def stage(root, dev, overlay, old, new, original):
    preflight(root, dev, old, new)
    verify(overlay, new, overlay.stat().st_dev)
    put(root, dev, BACKUP, original)
    verify(root, {BACKUP: old[ACTIVE]}, dev)
    for p in sorted(set(new) - {ACTIVE}):
        put(root, dev, p, (overlay/p).read_bytes())
        verify(root, {p: new[p]}, dev)
    put(root, dev, PENDING, (overlay/ACTIVE).read_bytes())
    verify(root, {PENDING: new[ACTIVE], ACTIVE: old[ACTIVE]}, dev)
    os.replace(root/PENDING, root/ACTIVE)
    result = old | new | {BACKUP: old[ACTIVE]}
    verify(root, result, dev)
    return result


def disk(*args):
    return subprocess.check_output(['/usr/sbin/diskutil', *args], timeout=25)


def plist(*args):
    return plistlib.loads(disk(*args))


def find_target():
    rows = plist('list', '-plist', 'external', 'physical')['AllDisksAndPartitions']
    hits = [(w['DeviceIdentifier'], p['DeviceIdentifier']) for w in rows
            if w['OSInternal'] is False and w['Size'] == SIZE and len(w.get('Partitions', ())) == 1
            for p in w['Partitions'] if p['Content'] == 'DOS_FAT_32' and p['VolumeName'] == VOLUME and p.get('VolumeUUID') == UUID]
    require(len(hits) == 1, 'known external DENALIP2 absent or ambiguous')
    return hits[0]


def identify(whole, part):
    require(find_target() == (whole, part), 'external device mapping changed')
    h = plist('info', '-plist', whole)
    s = plist('info', '-plist', part)
    require(h['BusProtocol'] == 'USB' and h['MediaName'] == 'Cruzer Force' and not h['Internal'] and
            h['RemovableMedia'] is True and h['Size'] == SIZE and s['DeviceTreePath'] == h['DeviceTreePath'] and
            s['ParentWholeDisk'] == whole and s['FilesystemType'] == 'msdos' and
            s['VolumeUUID'] == UUID and s['FilesystemName'] == 'MS-DOS FAT32', 'physical USB identity does not match')
    return s


def mounted(whole, part, writable):
    s = identify(whole, part)
    require(s['MountPoint'] == str(MOUNT) and s['WritableVolume'] is writable and os.path.ismount(MOUNT),
            'unexpected volume mount flags or path')
    return MOUNT.stat().st_dev


def deploy(bundle, overlay, old, new):
    whole, part = find_target()
    receipt = bundle/'usb-readback.json'
    local = Path(tempfile.mkdtemp(prefix='clear-usb-prior-', dir=bundle))/'unixnu.before-clear.toml'
    require(not os.path.lexists(receipt), 'deployment receipt already exists')
    if identify(whole, part).get('MountPoint'):
        print(disk('unmount', part).decode().strip(), flush=True)
    print(disk('mount', 'readOnly', part).decode().strip(), flush=True)
    preflight(MOUNT, mounted(whole, part, False), old, new)
    original = (MOUNT/ACTIVE).read_bytes()
    with local.open('xb') as f:
        f.write(original)
        f.flush()
        os.fsync(f.fileno())
    require(sha(local) == old[ACTIVE], 'local prior menu readback mismatch')
    print(disk('unmount', part).decode().strip(), flush=True)
    identify(whole, part)
    print(disk('mount', part).decode().strip(), flush=True)
    result = stage(MOUNT, mounted(whole, part, True), overlay, old, new, original)
    print(disk('unmount', part).decode().strip(), flush=True)
    identify(whole, part)
    print(disk('mount', 'readOnly', part).decode().strip(), flush=True)
    verify(MOUNT, result, mounted(whole, part, False))
    print(disk('eject', whole).decode().strip(), flush=True)
    record = {'before_sha256': old, 'read_only_remount_sha256': result, 'volume_uuid': UUID, 'whole_bytes': SIZE,
              'disk_at_deployment': whole, 'partition_at_deployment': part, 'local_rollback': str(local.relative_to(ROOT)),
              'ejected': True, 'hardware_execution': False, 'internal_media_modified': False}
    with receipt.open('x') as f:
        json.dump(record, f, indent=2)
        f.write('\n')
    print(receipt, len(result), 'files verified', flush=True)


def main():
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.add_argument('--deploy', action='store_true', help='write only the previously verified external DENALIP2')
    args = p.parse_args()
    require(os.geteuid() != 0, 'non-root only')
    os.umask(0o077)
    data = inputs()
    if args.deploy:
        deploy(*data)
    else:
        print('Pinned local overlay and previous read-back verified. No disk accessed.')


if __name__ == '__main__':
    main()
