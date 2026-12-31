"""Verify or stage the corrected CPU0 clear-active v2 probe on the known Denali USB."""
import argparse
import json
import os
import plistlib
import stat
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

import denali_timer_clear_active_bundle as field
from denali_gic_field_bundle import inspect_adt, observe_menu
from marker_rehearsal import CLEAR_ACTIVE_MARKER_SHA
from r0 import require, sha
from sources import ROOT


@dataclass(frozen=True)
class MenuSwitch:
    tag: str
    prior_count: int

    @property
    def backup(self):
        return f'EFI/UniXNU/unixnu.before-{self.tag}.toml'

    @property
    def pending(self):
        return f'EFI/UniXNU/unixnu.{self.tag}-new.toml'


CLEAR_ACTIVE = MenuSwitch('clear-active', 31)
SNAPSHOT = MenuSwitch('snapshot', 35)
MASK = MenuSwitch('imask', 39)
DWELL = MenuSwitch('dwell', 43)
ROUTE = MenuSwitch('route', 47)
PAIR = MenuSwitch('pair', 51)
CADENCE = MenuSwitch('cadence', 55)
TRACK = MenuSwitch('track', 59)
PERIOD = MenuSwitch('period', 63)
SOURCE = MenuSwitch('source', 67)
STATUS = MenuSwitch('status', 71)
ICC = MenuSwitch('icc', 75)
SYNDROME = MenuSwitch('syndrome', 79)
BPR = MenuSwitch('bpr', 83)
ECHO = MenuSwitch('echo', 87)
IIDR = MenuSwitch('iidr', 91)
EC0_RECORD = MenuSwitch('ec0-record', 95)
DEBUG_REQUEST = MenuSwitch('debug-request', 100)
PANIC_REASON = MenuSwitch('panic-reason', 105)
METHOD_FIX = MenuSwitch('method-fix', 110)
RETURN_CODE = MenuSwitch('return-code', 115)
CACHE_COUNTS = MenuSwitch('cache-counts', 120)
OBSERVER_SWITCHES = (EC0_RECORD, DEBUG_REQUEST, PANIC_REASON, METHOD_FIX, RETURN_CODE, CACHE_COUNTS)
ACTIVE = 'EFI/UniXNU/unixnu.toml'
BACKUP = CLEAR_ACTIVE.backup
PENDING = CLEAR_ACTIVE.pending
NEW = {ACTIVE, *('EFI/UniXNU/Payloads/'+name for name in
                 ('ClearActiveMarker.efi', 'timer-clear-active.macho', 'timer-clear-active.macho.adt'))}
VOLUME = 'DENALIP2'
MOUNT = Path('/Volumes')/VOLUME
SIZE = 30765219840
UUID = '26DAAD03-FA85-3B91-8017-5CDD1C7624DD'


def load(rel):
    return json.loads((ROOT/rel).read_text())


def inputs():
    evidence = load('evidence/denali-timer-clear-active-tcg.json')
    require(evidence.get('status') == 'tcg_verified_v2', 'obsolete or unverified clear-active bundle')
    bundle = (ROOT/evidence['field_bundle']).resolve(strict=True)
    require(bundle.parent == ROOT/'build' and bundle.name.startswith('timer-clear-active-v2-bundle-') and
            sha(bundle/'verified.json') == evidence['manifest_sha256'], 'unexpected clear-active manifest')
    manifest = load(bundle/'verified.json')
    capture = (ROOT/manifest['tcg_capture']).resolve(strict=True)
    require(capture == ROOT/evidence['tcg_capture'] and
            sha(capture/'verified.json') == manifest['tcg_sha256'] == evidence['tcg_sha256'],
            'wrong clear-active controls')
    field.verify_capture(capture)
    observe_menu((bundle/'menu-serial.log').read_bytes(), field.WITNESSES)
    overlay = bundle/'overlay'
    receipt = ROOT/load('evidence/denali-timer-clear-usb.json')['receipt']
    require(sha(receipt) == evidence['prior_readback_sha256'], 'previous USB receipt drift')
    previous = load(receipt)
    old, new = previous['read_only_remount_sha256'], manifest['files']
    require(previous['volume_uuid'] == UUID and previous['whole_bytes'] == SIZE and previous['ejected'] is True and
            len(old) == 31 and set(new) == NEW and set(new) & set(old) == {ACTIVE} and
            old[ACTIVE] == manifest['prior_menu_sha256'] == field.PRIOR_MENU and
            manifest['rollback'] == Path(BACKUP).name and sha(bundle/manifest['rollback']) == old[ACTIVE],
            'wrong prior clear readback or rollback')
    verify(overlay, new, overlay.stat().st_dev)
    payloads = overlay/'EFI/UniXNU/Payloads'
    page = payloads/'timer-clear-active.macho'
    inspect_adt(payloads/'timer-clear-active.macho.adt')
    require(sha(page) == CLEAR_ACTIVE_MARKER_SHA and
            (payloads/'ClearActiveMarker.efi').read_bytes().count(page.read_bytes()) == 1 and
            (overlay/ACTIVE).read_text() == field.menu((bundle/manifest['rollback']).read_text()),
            'wrong clear-active v2 payload or menu')
    return bundle, overlay, old, new


def verify(root, records, dev):
    for name, digest in records.items():
        f = root/name
        st = f.lstat()
        require(f.resolve(strict=True) == f and st.st_dev == dev and stat.S_ISREG(st.st_mode) and sha(f) == digest,
                f'wrong or redirected file: {name}')


def preflight(root, dev, old, new, switch=CLEAR_ACTIVE):
    verify(root, old, dev)
    for rel in set(new) - {ACTIVE} | {switch.backup, switch.pending}:
        require(not os.path.lexists(root/rel), f'expected unused deployment path: {rel}')


def put(root, dev, rel, data):
    f = root/rel
    require(root.stat().st_dev == f.parent.stat().st_dev == dev and f.parent.resolve(strict=True) == f.parent,
            'target changed before write')
    with f.open('xb') as out:
        out.write(data)
        out.flush()
        os.fsync(out.fileno())


def stage(root, dev, overlay, old, new, original, switch=CLEAR_ACTIVE):
    preflight(root, dev, old, new, switch)
    verify(overlay, new, overlay.stat().st_dev)
    put(root, dev, switch.backup, original)
    verify(root, {switch.backup: old[ACTIVE]}, dev)
    for p in sorted(set(new) - {ACTIVE}):
        put(root, dev, p, (overlay/p).read_bytes())
        verify(root, {p: new[p]}, dev)
    put(root, dev, switch.pending, (overlay/ACTIVE).read_bytes())
    verify(root, {switch.pending: new[ACTIVE], ACTIVE: old[ACTIVE]}, dev)
    os.replace(root/switch.pending, root/ACTIVE)
    result = old | new | {switch.backup: old[ACTIVE]}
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


def deploy(bundle, overlay, old, new, switch=CLEAR_ACTIVE):
    if switch == CACHE_COUNTS:
        from denali_counts_usb import inputs as counts_inputs
        require((bundle, overlay, old, new) == counts_inputs(), 'unqualified counts package')
    if switch == RETURN_CODE:
        from denali_return_usb import inputs as return_inputs
        require((bundle, overlay, old, new) == return_inputs(), 'unqualified return observer package')
    if switch == METHOD_FIX:
        from denali_method_usb import inputs as method_inputs
        require((bundle, overlay, old, new) == method_inputs(), 'unqualified method fix package')
    if switch == PANIC_REASON:
        from denali_reason_usb import inputs as reason_inputs
        require((bundle, overlay, old, new) == reason_inputs(), 'unqualified panic reason package')
    if switch == DEBUG_REQUEST:
        from denali_request_usb import inputs as request_inputs
        require((bundle, overlay, old, new) == request_inputs(), 'unqualified request package')
    if switch == EC0_RECORD:
        from denali_ec0_usb import inputs as ec0_inputs
        require((bundle, overlay, old, new) == ec0_inputs(), 'unqualified EC0 package')
    require(switch in (CLEAR_ACTIVE, SNAPSHOT, MASK, DWELL, ROUTE, PAIR, CADENCE, TRACK, PERIOD, SOURCE, STATUS,
                       ICC, SYNDROME, BPR, ECHO, IIDR, *OBSERVER_SWITCHES) and
            len(old) == switch.prior_count and len(new) == (5 if switch in OBSERVER_SWITCHES else 4) and
            set(old) & set(new) == {ACTIVE},
            'unexpected deployment file set')
    receipt = bundle/'usb-readback.json'
    require(not os.path.lexists(receipt), 'deployment receipt already exists')
    whole, part = find_target()
    guard = None
    if switch == CACHE_COUNTS:
        from denali_counts_usb import bind_session
        guard = bind_session(whole, part)
    local = Path(tempfile.mkdtemp(prefix=f'{switch.tag}-usb-prior-', dir=bundle))/Path(switch.backup).name
    if identify(whole, part).get('MountPoint'):
        print(disk('unmount', part).decode().strip(), flush=True)
    identify(whole, part)
    print(disk('mount', 'readOnly', part).decode().strip(), flush=True)
    preflight(MOUNT, mounted(whole, part, False), old, new, switch)
    if guard:
        guard()
    original = (MOUNT/ACTIVE).read_bytes()
    with local.open('xb') as f:
        f.write(original)
        f.flush()
        os.fsync(f.fileno())
    require(sha(local) == old[ACTIVE], 'local prior menu readback mismatch')
    print(disk('unmount', part).decode().strip(), flush=True)
    identify(whole, part)
    print(disk('mount', part).decode().strip(), flush=True)
    dev = mounted(whole, part, True)
    if guard:
        guard()
    result = stage(MOUNT, dev, overlay, old, new, original, switch)
    if guard:
        guard()
    print(disk('unmount', part).decode().strip(), flush=True)
    identify(whole, part)
    print(disk('mount', 'readOnly', part).decode().strip(), flush=True)
    verify(MOUNT, result, mounted(whole, part, False))
    require(len(result) == switch.prior_count + len(new) and not os.path.lexists(MOUNT/switch.pending), 'incomplete menu switch')
    identify(whole, part)
    if guard:
        guard()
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
