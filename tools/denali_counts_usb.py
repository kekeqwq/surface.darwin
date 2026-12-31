"""Validate S049 locally. Only --deploy opens a new attachment of the known DENALIP2."""
import argparse
import hashlib
import json
import os
import plistlib
import subprocess

import denali_counts_bundle as bundle
import denali_timer_clear_active_usb as usb
from r0 import require, sha
from sources import ROOT

WORK = ROOT/'build/cache-counts-bundle-xxt7o0dz'
MANIFEST = 'a279c6e05f921e50b263d47bdbe0dd150ef4af45c6ff4d6392de87aca700207d'
LEAF = ROOT/'build/return-reconnect-hE5NONNa/after.json'
LEAF_PIN = 'c05b9b2cff0d6c09ad75ce774060ba5fd3558373b154e7cd589233cf461f9a55'


def inputs():
    require(os.geteuid() and bundle.tcg.cal.private(WORK) and sha(WORK/'verified.json') == MANIFEST and
            LEAF.resolve(strict=True) == LEAF and sha(LEAF) == LEAF_PIN, 'wrong S049 package or previous identity record')
    data = json.loads((WORK/'verified.json').read_bytes())
    _, _, _, boundary = bundle.qualify()
    require(data == bundle.manifest(WORK, data['files'], boundary), 'wrong gates or release')
    bundle.check_files(WORK, data['files'])
    return WORK, WORK/'overlay', bundle.previous(), data['files']


def nodes(root):
    yield root
    for child in root.get('IORegistryEntryChildren', []):
        yield from nodes(child)


def identify(roots, previous, whole, part):
    require(len(roots) == 1, 'Cruzer Force absent or ambiguous')
    root = roots[0]
    expected = previous['identity'].copy()
    serial = expected.pop('serial_match')
    required = {'USB Vendor Name': 'SanDisk', 'USB Product Name': 'Cruzer Force', 'locationID': 0x01120000,
                'idVendor': 0x0781, 'idProduct': 0x557d, 'IOObjectClass': 'IOUSBHostDevice', 'bDeviceClass': 0}
    require(expected == required and all(root.get(k) == v for k, v in required.items()) and root.get('USB Serial Number')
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


def bind_session(whole, part):
    require(sha(LEAF) == LEAF_PIN and bundle.tcg.cal.private(WORK), 'expected private previous identity')
    previous = json.loads(LEAF.read_bytes())

    def current():
        usb.identify(whole, part)
        raw = subprocess.check_output(['/usr/sbin/ioreg', '-a', '-l', '-r', '-n', 'Cruzer Force', '-p', 'IOService'],
                                      timeout=12)
        return identify(plistlib.loads(raw), previous, whole, part)

    start = current()
    # Reserve the attachment before the first unmount. An interrupted attempt cannot be retried in this session.
    with (WORK/f'attachment-{start["session"]}.json').open('x') as f:
        json.dump(start, f, indent=2)
        f.write('\n')
        f.flush()
        os.fsync(f.fileno())

    def guard():
        require(current() == start, 'USB attachment changed during deployment')

    guard()
    return guard


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--deploy', action='store_true')
    args = parser.parse_args()
    os.umask(0o077)
    prepared = inputs()
    if args.deploy:
        usb.deploy(*prepared, usb.CACHE_COUNTS)
    else:
        print('Verified S049 field pair, early VM, EL1 controls, C2, narrow GOP and manual menu. No device opened.')
