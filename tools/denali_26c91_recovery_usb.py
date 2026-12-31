"""Install the manual Y91 boot entry on the verified SSD09 SanDisk, then read back and eject."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import shutil
import struct

from denali_26c91_recovery_boot import DRIVER, STEM, TREE, TRUST, PAYLOAD, ARGS, TITLE, menu, rk
import denali_26c91_recovery_media as media
from denali_26c91_transfer import prior, usb, connect, idle, store, sha, require, FIELD
from denali_26c91_transfer_readback import switch, release
from denali_protection_evidence import record
from sources import ROOT

WORK = media.WORK/'boot-oi_dnxxl'
BUNDLE = '30abccf4defecad97878a44912bdd1b87f254cccf266b4f6fcc32650b8a82af1'
SWITCH = usb.MenuSwitch('y91', 189)
MOUNT = usb.MOUNT
DISK = media.recovery.DISK
RESULT = WORK/'usb-readback.json'
REPORT = ROOT/'evidence/denali-26c91-recovery-usb.json'


def inputs():
    require(sha(WORK/'bundle.json') == BUNDLE and sha(media.recovery.REPORT) == media.CHECK,
            'unknown boot package')
    m = json.loads((WORK/'bundle.json').read_bytes())
    files = m['files']
    overlay = WORK/'overlay'
    expected = {PAYLOAD+k for k in (DRIVER, STEM, TREE, TRUST)} | {usb.ACTIVE}
    require(m['input'] == media.CHECK and files.keys() == expected and
            m['loader_source'] == sha(WORK/'DarwinBoot.c') and (overlay/usb.ACTIVE).read_text() == menu(),
            'other boot files')
    usb.verify(overlay, files, overlay.stat().st_dev)
    g = m['geometry']
    require((g['used'], g['head']) == rk.memory(g['end'])[:2] and
            g['end'] == (overlay/PAYLOAD/STEM).stat().st_size and
            g['head'] == 0x7ca98000 and g['entry'] == 0x4ba0488 and
            (overlay/PAYLOAD/TRUST).stat().st_size == rk.TRUST_BYTES, 'boot file geometry')
    exe = (overlay/PAYLOAD/DRIVER).read_bytes()
    pe, = struct.unpack_from('<I', exe, 60)
    require(exe[:2] == b'MZ' and exe[pe:pe+6] == b'PE\0\0\x64\xaa'
            and struct.unpack_from('<H', exe, pe+24+68)[0] == 11 and
            all(bytes.fromhex(k) in exe for k in (media.recovery.DIGEST,
                *(files[PAYLOAD+t] for t in (TREE, TRUST, STEM)))), 'driver payload checks')
    prior_files = json.loads((prior.WORK/'usb-readback.json').read_bytes())
    old = prior_files['expected_all_sha256']
    active = prior_files['read_only_remount_sha256']
    require(len(old) == SWITCH.prior_count-1 and len(active) == 15 and
            set(old) & set(files) == {usb.ACTIVE} and DISK not in old and SWITCH.backup not in old,
            'wrong SSD09 predecessor')
    return old, active, files


def deploy():
    old, active, new = inputs()
    whole, part, session, guard = connect()
    dev = switch(whole, part, guard, False)
    guard()
    tx = media.WORK/f'recovery-{session.stem}.json'
    exported = json.loads(tx.read_bytes())
    require(exported == {'input': media.CHECK, 'digest': media.recovery.DIGEST, 'bytes': media.recovery.SIZE,
            'file': DISK, 'attachment': sha(session), 'previous_menu': old[usb.ACTIVE],
            'menu_changed': False, 'paths_retained': len(old), 'readback': True}, 'unverified USB recovery image')
    media.check_usb(dev)
    require(not os.path.lexists(RESULT) and not os.path.lexists(WORK/'handoff.json'), 'transaction already started')
    prior.inventory(old, dev)
    checked = active | new | {SWITCH.backup: old[usb.ACTIVE]}
    require(len(checked) == 20 and shutil.disk_usage(MOUNT).free > (384 << 20), 'file set or free space')
    usb.preflight(MOUNT, dev, {usb.ACTIVE: old[usb.ACTIVE]}, new, SWITCH)
    idle()
    original = (MOUNT/usb.ACTIVE).read_bytes()
    backup = WORK/'previous.toml'
    with backup.open('xb') as out:
        out.write(original)
        out.flush()
        os.fsync(out.fileno())
    require(sha(backup) == old[usb.ACTIVE], 'menu backup')
    store(WORK/'handoff.json', {'bundle': BUNDLE, 'attachment': sha(session), 'recovery': sha(tx),
                                'backup': sha(backup)})
    try:
        dev = switch(whole, part, guard, True)
        guard()
        media.check_usb(dev)
        prior.inventory(old, dev)
        print('Saving SSD09 menu and copying Y91. Switch only after payload readback.', flush=True)
        # The preceding 1.72 GiB recovery extent uses streaming verification, never read_bytes().
        actual = usb.stage(MOUNT, dev, WORK/'overlay', {usb.ACTIVE: old[usb.ACTIVE]}, new, original, SWITCH)
        require(actual == new | {SWITCH.backup: old[usb.ACTIVE]}, 'unexpected switch')
    finally:
        dev = switch(whole, part, guard, False)
    readback(whole, part, guard, session, dev)


def readback(whole, part, guard, session, dev):
    old, active, new = inputs()
    tx = media.WORK/f'recovery-{session.stem}.json'
    require(json.loads((WORK/'handoff.json').read_bytes()) ==
            {'bundle': BUNDLE, 'attachment': sha(session), 'recovery': sha(tx), 'backup': old[usb.ACTIVE]}
            and sha(WORK/'previous.toml') == old[usb.ACTIVE] and not os.path.lexists(RESULT), 'unrelated deployment')
    checked = active | new | {SWITCH.backup: old[usb.ACTIVE]}
    inventory = old | checked | {DISK: media.recovery.DIGEST}
    guard()
    require(len(inventory) == 194 and len(checked) == 20 and not os.path.lexists(MOUNT/SWITCH.pending)
            and usb.mounted(whole, part, False) == dev, 'incomplete recovery layout')
    print('Verifying 194 paths and 21 full digests on read-only media.', flush=True)
    prior.inventory(inventory, dev)
    usb.verify(MOUNT, checked, dev)
    media.check_usb(dev, verify=True)
    guard()
    usb.verify(MOUNT, {usb.ACTIVE: new[usb.ACTIVE], SWITCH.backup: old[usb.ACTIVE]}, dev)
    release('eject', whole, guard)
    require(not os.path.ismount(MOUNT), 'USB still mounted')
    store(RESULT, {'handoff': sha(WORK/'handoff.json'), 'expected_all_sha256': inventory,
                   'read_only_remount_sha256': checked | {DISK: media.recovery.DIGEST},
                   'ejected': True, 'surface_run': False})
    print('Y91 Recovery ejected.', flush=True)


def publish():
    old, active, new = inputs()
    receipt = json.loads(RESULT.read_bytes())
    checked = active | new | {SWITCH.backup: old[usb.ACTIVE], DISK: media.recovery.DIGEST}
    require(receipt == {'handoff': sha(WORK/'handoff.json'), 'expected_all_sha256': old | checked,
                        'read_only_remount_sha256': checked, 'ejected': True, 'surface_run': False}
            and len(old | checked) == 194 and len(checked) == 21, 'readback receipt')
    g = json.loads((WORK/'bundle.json').read_bytes())['geometry']
    record(REPORT, {'scope': 'Manual Apple Recovery in RAM, read-only Samsung controller, not a Surface result.',
                    'build': '26C91', 'release': '27.3.1', 'title': TITLE, 'args': ARGS,
                    'prior_hardware_report': FIELD, 'evidence_sha256': media.CHECK, 'bundle_sha256': BUNDLE,
                    'files_sha256': new | {DISK: media.recovery.DIGEST, SWITCH.backup: old[usb.ACTIVE]},
                    'ramdisk_bytes': media.recovery.SIZE, 'early_allocation_bytes': g['head'],
                    'readback_sha256': sha(RESULT), 'paths_checked': 194, 'digests_reread': 21,
                    'ejected': True, 'autoboot': False, 'internal_writes_enabled': False,
                    'installer_ui_observed': False, 'surface_boot_observed': False})


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument('--deploy', action='store_true')
    action.add_argument('--finish-readback', action='store_true')
    action.add_argument('--publish', action='store_true')
    options = parser.parse_args()
    os.umask(0o077)
    with (media.WORK/'media.lock').open('a') as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        if options.deploy:
            deploy()
        elif options.finish_readback:
            whole, part, session, guard = connect()
            dev = switch(whole, part, guard, False)
            readback(whole, part, guard, session, dev)
        publish()
