"""Stage the original 26C91 APFS recovery extent on the existing SSD09 volume. No menu change."""
import argparse
import fcntl
import hashlib
import json
import os
import shutil
import time

import denali_26c91_recovery as recovery
from denali_26c91_transfer import prior, usb, connect, idle, require, checked, store, sha
from denali_26c91_transfer_readback import switch

CHECK = 'cbf8703e32b6f924eb004c6a50678d73b8a59000dda717215967acde5f053a5f'
DEST = usb.MOUNT/recovery.DISK
TEMP = usb.MOUNT/'Y91BASE.TMP'
WORK = recovery.WORK
CHUNK = 2 << 20


def check_usb(dev, verify=False):
    st = checked(DEST, dev)
    require(st.st_size == recovery.SIZE and not os.path.lexists(TEMP), 'wrong USB recovery file')
    if verify:
        with DEST.open('rb') as f:
            require(os.path.samestat(st, os.fstat(f.fileno())) and
                    hashlib.file_digest(f, 'sha256').hexdigest() == recovery.DIGEST,
                    'USB recovery readback mismatch')


def write_image(dev, guard, session):
    if os.path.lexists(DEST):
        check_usb(dev)
        return
    journal = WORK/'recovery-media-start.json'
    spec = {'transfer': CHECK, 'volume_uuid': usb.UUID, 'object': DEST.name, 'digest': recovery.DIGEST}
    if not os.path.lexists(journal):
        require(not os.path.lexists(TEMP), 'foreign temporary file')
        store(journal, spec)
    require(json.loads(journal.read_bytes()) == spec, 'foreign transaction')
    prefix = checked(TEMP, dev).st_size if os.path.lexists(TEMP) else None
    require((prefix or 0) <= recovery.SIZE and shutil.disk_usage(usb.MOUNT).free + (prefix or 0) >
            recovery.SIZE + (512 << 20), 'transfer space or length')
    image = recovery.RAW
    stats = recovery.private(image)
    require(stats.st_size == recovery.RAW_SIZE and not stats.st_mode & 0o222, 'non-final source')
    digest = hashlib.sha256()
    guard()
    with image.open('rb') as src, TEMP.open('x+b' if prefix is None else 'r+b', buffering=0) as out:
        require(os.path.samestat(os.fstat(src.fileno()), stats) and
                os.path.samestat(os.fstat(out.fileno()), checked(TEMP, dev)) and
                os.fstat(out.fileno()).st_size == (prefix or 0), 'file replaced')
        src.seek(recovery.OFFSET)
        pos = 0
        while pos < recovery.SIZE:
            n = min(CHUNK, recovery.SIZE-pos)
            data = src.read(n)
            require(len(data) == n, 'short source extent')
            digest.update(data)
            present = min(n, max(0, (prefix or 0)-pos))
            if present:
                require(out.read(present) == data[:present], 'foreign or corrupt prefix')
            if present < n:
                require(out.write(data[present:]) == n-present, 'short USB write')
            pos += n
            if pos == recovery.SIZE or pos % (128 << 20) == 0:
                os.fsync(out.fileno())
                require(out.tell() == pos and os.path.samestat(os.fstat(out.fileno()), checked(TEMP, dev)),
                        'USB changed')
                print('Recovery bytes', pos, 'of', recovery.SIZE, int(time.time()), flush=True)
        require(digest.hexdigest() == recovery.DIGEST and os.fstat(out.fileno()).st_size == pos
                and recovery.private(image).st_mtime_ns == stats.st_mtime_ns, 'changed image extent')
        before = os.fstat(out.fileno())
    guard()
    require(os.path.samestat(checked(TEMP, dev), before) and not os.path.lexists(DEST)
            and session.is_file(), 'staging path changed')
    TEMP.rename(DEST)


def stage():
    require(sha(recovery.REPORT) == CHECK, 'missing qualified BaseSystem')
    whole, part, session, guard = connect()
    receipt = json.loads((prior.WORK/'usb-readback.json').read_bytes())
    old = receipt['expected_all_sha256']
    active = receipt['read_only_remount_sha256']
    require(len(old) == 188 and len(active) == 15 and DEST.name not in old, 'different boot set')
    dev = switch(whole, part, guard, False)
    prior.inventory(old, dev)
    usb.verify(usb.MOUNT, {usb.ACTIVE: active[usb.ACTIVE]}, dev)
    if not os.path.lexists(DEST):
        idle()
        try:
            dev = switch(whole, part, guard, True)
            usb.verify(usb.MOUNT, {usb.ACTIVE: active[usb.ACTIVE]}, dev)
            write_image(dev, guard, session)
        finally:
            dev = switch(whole, part, guard, False)
    print('Read-only recovery verification', flush=True)
    check_usb(dev, verify=True)
    guard()
    require(usb.mounted(whole, part, False) == dev, 'volume changed')
    prior.inventory(old, dev)
    usb.verify(usb.MOUNT, active, dev)
    guard()
    tx = {'input': CHECK, 'digest': recovery.DIGEST, 'bytes': recovery.SIZE, 'file': DEST.name,
          'attachment': sha(session), 'previous_menu': old[usb.ACTIVE], 'menu_changed': False,
          'paths_retained': len(old), 'readback': True}
    result = WORK/f'recovery-{session.stem}.json'
    if not result.exists():
        store(result, tx)
    require(json.loads(result.read_bytes()) == tx, 'other result')
    print('Recovery read back, SSD09 menu unchanged.', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--stage', action='store_true', required=True)
    parser.parse_args()
    os.umask(0o077)
    with (WORK/'media.lock').open('a') as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        stage()
