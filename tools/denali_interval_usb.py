"""Check the interval release offline. Only --deploy may open the exact new Denali attachment."""
import argparse
import json
import os
import plistlib
import shutil
import subprocess
import tempfile
from pathlib import Path

import denali_counts_usb as previous
import denali_interval_bundle as bundle
import denali_timer_clear_active_usb as usb
from r0 import require, sha
from sources import ROOT

WORK = ROOT/'build/lock-interval-bundle-_w9jnsgr'
MANIFEST = 'c9aacc0c474cff899af12870a2f29187d72521fd051de35173295322ed5fea1b'
CANDIDATE = ROOT/'evidence/denali-lock-interval-candidate.json'
PIN = '8730fb8462c8bac9a2f57db9bb07c3d7516c2981b3fa16e69e346449ce7fb73e'
LAST = ROOT/'build/counts-reattach-oyswl0r1/after.json'
LAST_PIN = '27951f728c6f2fca0dffe76e521180f9fb5483cafa857929149f32c1d7897212'
RESERVED = '35e614a6f55c64d38274131ee38148cdfb6dffe7c43de3e97c7c663a53128140'
SWITCH = bundle.SWITCH


def predecessor():
    attachment, = previous.WORK.glob('attachment-*.json')
    require(sha(attachment) == RESERVED and sha(LAST) == LAST_PIN and sha(previous.LEAF) == previous.LEAF_PIN,
            'missing verified identity history')
    seen = json.loads(LAST.read_bytes())
    require(seen['same_physical_identity'] is True and seen['previous_session_reused'] is False and
            json.loads(attachment.read_bytes()).items() <= seen.items(), 'other previous attachment')
    return seen | {'identity': json.loads(previous.LEAF.read_bytes())['identity']}


def inputs():
    require(os.geteuid() and bundle.tcg.cal.private(WORK) and sha(WORK/'verified.json') == MANIFEST and
            sha(CANDIDATE) == PIN, 'unqualified release')
    predecessor()
    doc = json.loads(CANDIDATE.read_bytes())
    require(doc['manifest_sha256'] == MANIFEST and doc['bundle'] == str(WORK.relative_to(ROOT)) and
            sha(ROOT/'evidence/denali-interval-tcg.json') == doc['tcg_sha256'] and
            all(sha(ROOT/path) == pin for path, pin in doc['inputs'].items()), 'different release inputs')
    item = json.loads((WORK/'verified.json').read_bytes())
    require(item == doc['manifest'] == bundle.manifest(WORK, item['files'], bundle.qualify()), 'release gates drift')
    bundle.check_files(WORK, item['files'])
    return bundle.baseline(), item['files']


def binding(roots, prior, whole, part):
    record = previous.identify(roots, prior, whole, part)
    interface, = [n['IORegistryEntryID'] for n in previous.nodes(roots[0]) if n['IOObjectClass'] == 'IOUSBHostInterface']
    ids = [record['entry'], *record['media_ids'], interface]
    require(type(interface) is int and interface > 0 and len(set(ids)) == 4 and
            not set(ids).intersection([prior['entry'], *prior['media_ids'], prior['interface']]), 'reused USB instance')
    return record | {'interface': interface}


def current(whole, part, prior):
    info = usb.identify(whole, part)
    require(info['Size'] == 30764171264 and info['Internal'] is False and info['Ejectable'] is True and
            info['RemovableMedia'] is True and info['WritableMedia'] is True, 'not the removable FAT32 partition')
    raw = subprocess.check_output(['/usr/sbin/ioreg', '-a', '-l', '-r', '-n', 'Cruzer Force', '-p', 'IOService'], timeout=12)
    return binding(plistlib.loads(raw), prior, whole, part)


def store(path, obj):
    with path.open('x') as f:
        json.dump(obj, f, indent=2)
        f.write('\n')
        f.flush()
        os.fsync(f.fileno())


def reserve(whole, part, prior):
    start = current(whole, part, prior)
    require(not list(WORK.glob('attachment-*.json')), 'already reserved; do not retry this transaction')
    path = WORK/f'attachment-{start["session"]}.json'
    store(path, start)
    pin = sha(path)

    def guard():
        require(sha(path) == pin and current(whole, part, prior) == start, 'USB attachment changed')

    guard()
    return guard


def idle():
    p = subprocess.run(['/usr/sbin/lsof', '-nP', '+f', '--', str(usb.MOUNT)], check=False, capture_output=True, timeout=15)
    require(p.returncode == 1 and not p.stdout and not p.stderr, 'volume busy or open-file check failed')


def deploy():
    old, new = inputs()
    receipt = WORK/'usb-readback.json'
    require(len(old) == SWITCH.prior_count and set(new) == bundle.FILES and set(old) & set(new) == {usb.ACTIVE} and
            not os.path.lexists(receipt) and not list(WORK.glob('attachment-*.json')) and
            not list(WORK.glob('lock-interval-usb-prior-*')), 'already used or wrong file set')
    prior = predecessor()
    whole, part = usb.find_target()
    current(whole, part, prior)
    usb.mounted(whole, part, True)
    overlay = WORK/'overlay'
    require(shutil.disk_usage(usb.MOUNT).free > (128 << 20)+sum((overlay/k).stat().st_size for k in new) and
            shutil.disk_usage(ROOT).free > 12 << 30, 'USB or host space')
    idle()
    guard = reserve(whole, part, prior)
    local = Path(tempfile.mkdtemp(prefix='lock-interval-usb-prior-', dir=WORK))/Path(SWITCH.backup).name

    def remount(writable):
        guard()
        print(usb.disk('unmount', part).decode().strip(), flush=True)
        guard()
        args = ('mount', part) if writable else ('mount', 'readOnly', part)
        print(usb.disk(*args).decode().strip(), flush=True)
        guard()
        return usb.mounted(whole, part, writable)

    dev = remount(False)
    usb.preflight(usb.MOUNT, dev, old, new, SWITCH)
    guard()
    original = (usb.MOUNT/usb.ACTIVE).read_bytes()
    with local.open('xb') as f:
        f.write(original)
        f.flush()
        os.fsync(f.fileno())
    require(sha(local) == old[usb.ACTIVE], 'wrong backup')
    print('read-only preflight: 125 files; local backup verified', flush=True)
    dev = remount(True)
    guard()
    result = usb.stage(usb.MOUNT, dev, overlay, old, new, original, SWITCH)
    guard()
    dev = remount(False)
    usb.verify(usb.MOUNT, result, dev)
    require(result == old | new | {SWITCH.backup: old[usb.ACTIVE]} and len(result) == 130 and
            sum(result[k] == v for k, v in old.items()) == 124 and not os.path.lexists(usb.MOUNT/SWITCH.pending) and
            (usb.MOUNT/SWITCH.backup).read_bytes() == local.read_bytes() == original, 'readback or rollback mismatch')
    guard()
    print(usb.disk('eject', whole).decode().strip(), flush=True)
    require(not os.path.ismount(usb.MOUNT), 'still mounted')
    store(receipt, {'before_sha256': old, 'read_only_remount_sha256': result, 'volume_uuid': usb.UUID,
                    'whole_bytes': usb.SIZE, 'disk_at_deployment': whole, 'partition_at_deployment': part,
                    'local_rollback': str(local.relative_to(ROOT)), 'ejected': True, 'hardware_execution': False,
                    'internal_media_modified': False})
    print(receipt, len(result), 'files verified', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--deploy', action='store_true')
    options = parser.parse_args()
    os.umask(0o077)
    if options.deploy:
        deploy()
    else:
        inputs()
        print('Verified both image pairs, logs, controls, manual menu and lineage locally. No device opened.')
