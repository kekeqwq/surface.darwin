"""Validate the S130 follow-up offline. Only --deploy operates on the single designated attachment."""
import argparse
import hashlib
import json
import os
import plistlib
import shutil
import subprocess
import tempfile
from pathlib import Path

import denali_interval_usb as previous
import denali_protection_bundle as bundle
import denali_timer_clear_active_usb as usb
from denali_counts_usb import nodes
from denali_interval_usb import idle, store
from denali_protection_evidence import CANDIDATE, TCG, WORK
from r0 import require, sha
from sources import ROOT

MANIFEST = '4e785abce50fb1c9609bfb38ea4dba34514ad91b6f097896a14799ce0ac491bf'
PIN = '590fc72828d71622571765186a7b9eecf72c3f3080ce6d84c8461e901e6f9818'
SWITCH = bundle.SWITCH


def predecessor():
    attachment, = previous.WORK.glob('attachment-*.json')
    report = ROOT/'evidence/denali-lock-interval-usb.json'
    require(sha(report) == bundle.live.USB and
            sha(attachment) == json.loads(report.read_bytes())['attachment']['attachment_sha256'],
            'different previous attachment')
    return json.loads(attachment.read_bytes()) | {'identity': previous.predecessor()['identity']}


def identify(roots, previous, whole, part):
    require(len(roots) == 1, 'Cruzer Force absent or ambiguous')
    root = roots[0]
    expected = previous['identity'].copy()
    serial = expected.pop('serial_match')
    required = {'USB Vendor Name': 'SanDisk', 'USB Product Name': 'Cruzer Force', 'locationID': 0x01120000,
                'idVendor': 0x0781, 'idProduct': 0x557d, 'IOObjectClass': 'IOUSBHostDevice', 'bDeviceClass': 0}
    require(expected == required, 'different previous USB identity')
    # The same SanDisk is now plugged into the observed new port. Lock the transaction to that port.
    required['locationID'] = 0x00132000
    require(all(root.get(k) == v for k, v in required.items()) and root.get('USB Serial Number')
            and root['USB Serial Number'] == root.get('kUSBSerialNumberString') and
            hashlib.sha256(root['USB Serial Number'].encode()).hexdigest() == serial, 'unexpected physical USB identity')
    tree = list(nodes(root))
    classes = [node['IOObjectClass'] for node in tree]
    require(all(classes.count(k) == 1 for k in ('IOUSBHostDevice', 'IOUSBHostInterface', 'IOUSBMassStorageDriver',
                                                 'IOBlockStorageDriver')), 'not one mass-storage leaf')
    media = [n for n in tree if n['IOObjectClass'] == 'IOMedia']
    require([(n['BSD Name'], n['Whole'], n['Leaf'], n['Content'], n['Size']) for n in media] == [
            (whole, True, False, 'FDisk_partition_scheme', usb.SIZE), (part, False, True, 'DOS_FAT_32', 30764171264)] and
            all(n['Removable'] and n['Ejectable'] for n in media), 'unexpected device topology or BSD name')
    record = {'session': root['sessionID'], 'entry': root['IORegistryEntryID'], 'media': [whole, part],
              'media_ids': [n['IORegistryEntryID'] for n in media]}
    ids = [record['entry'], *record['media_ids']]
    require(all(type(v) is int and v > 0 for v in (record['session'], *ids)) and len(set(ids)) == 3 and
            record['session'] != previous['session'] and not set(ids).intersection([previous['entry'], *previous['media_ids']]),
            'not a fresh device session')
    return record


def inputs():
    require(os.geteuid() and bundle.tcg.cal.private(WORK) and sha(WORK/'verified.json') == MANIFEST and
            sha(CANDIDATE) == PIN, 'unqualified release')
    predecessor()
    doc = json.loads(CANDIDATE.read_bytes())
    require(doc['manifest_sha256'] == MANIFEST and doc['bundle'] == str(WORK.relative_to(ROOT)) and
            sha(TCG) == doc['tcg_sha256'] and
            all(sha(ROOT/path) == pin for path, pin in doc['inputs'].items()), 'different release inputs')
    item = json.loads((WORK/'verified.json').read_bytes())
    require(item == doc['manifest'] == bundle.manifest(WORK, item['files'], bundle.qualify()), 'release gates drift')
    bundle.check_files(WORK, item['files'])
    return bundle.baseline(), item['files']


def binding(roots, prior, whole, part):
    record = identify(roots, prior, whole, part)
    interface, = [n['IORegistryEntryID'] for n in nodes(roots[0]) if n['IOObjectClass'] == 'IOUSBHostInterface']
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


def deploy():
    old, new = inputs()
    receipt = WORK/'usb-readback.json'
    require(len(old) == SWITCH.prior_count and set(new) == bundle.FILES and set(old) & set(new) == {usb.ACTIVE} and
            not os.path.lexists(receipt) and not list(WORK.glob('attachment-*.json')) and
            not list(WORK.glob('protection-usb-prior-*')), 'already used or wrong file set')
    prior = predecessor()
    whole, part = usb.find_target()
    current(whole, part, prior)
    usb.mounted(whole, part, True)
    overlay = WORK/'overlay'
    require(shutil.disk_usage(usb.MOUNT).free > (128 << 20)+sum((overlay/k).stat().st_size for k in new) and
            shutil.disk_usage(ROOT).free > 12 << 30, 'USB or host space')
    idle()
    guard = reserve(whole, part, prior)
    local = Path(tempfile.mkdtemp(prefix='protection-usb-prior-', dir=WORK))/Path(SWITCH.backup).name

    def remount(writable):
        guard()
        print(usb.disk('unmount', part).decode().strip(), flush=True)
        guard()
        args = ('mount', part) if writable else ('mount', 'readOnly', part)
        print(usb.disk(*args).decode().strip(), flush=True)
        guard()
        return usb.mounted(whole, part, writable)

    dev = remount(False)
    print('Checking the 130 prior files read-only', flush=True)
    usb.preflight(usb.MOUNT, dev, old, new, SWITCH)
    guard()
    original = (usb.MOUNT/usb.ACTIVE).read_bytes()
    with local.open('xb') as f:
        f.write(original)
        f.flush()
        os.fsync(f.fileno())
    require(sha(local) == old[usb.ACTIVE], 'wrong backup')
    print('read-only preflight: 130 files; local backup verified', flush=True)
    dev = remount(True)
    guard()
    print('Staging after second preflight', flush=True)
    result = usb.stage(usb.MOUNT, dev, overlay, old, new, original, SWITCH)
    guard()
    dev = remount(False)
    usb.verify(usb.MOUNT, result, dev)
    require(result == old | new | {SWITCH.backup: old[usb.ACTIVE]} and len(result) == 135 and
            sum(result[k] == v for k, v in old.items()) == 129 and not os.path.lexists(usb.MOUNT/SWITCH.pending) and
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
