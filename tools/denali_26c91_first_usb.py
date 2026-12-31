"""Stage the verified System sector cache beside the existing Recovery without changing the menu."""
import fcntl
import hashlib
import json
import os
import shutil

from denali_26c91_bootstrap import CACHE, FILE, inputs, sha
import denali_26c91_recovery_update as u
from denali_26c91_transfer import checked, usb, require, store

BEFORE = u.ROOT/'evidence/denali-26c91-z02-usb.json'
RECEIPT = u.media.WORK/'boot-1oo9mdos/usb-readback.json'
PIN = '86c43762e94d4f6930bd431a6d2bb7ce2754b1a00e89bd1439089375ddc08955'
OUT = usb.MOUNT/FILE
TEMP = usb.MOUNT/'SYSTEM01.TMP'


def stage():
    info = inputs()
    source = CACHE/FILE
    require(sha(source) == info['sha256'], 'cache changed')
    old = u.base(BEFORE, RECEIPT, PIN)
    whole, part, session, guard = u.connect()
    dev = u.switch(whole, part, guard, False)
    state = json.loads(u.verification(BEFORE, session).read_bytes())
    guard()
    require(u.snapshot(BEFORE, session, dev) == state, 'recheck Recovery first')
    u.prior.inventory(old, dev)
    usb.verify(usb.MOUNT, {usb.ACTIVE: old[usb.ACTIVE]}, dev)
    if not os.path.lexists(OUT):
        marker = CACHE/'first-stage.json'
        proof = {'previous': PIN, 'filename': FILE, 'sha256': info['sha256'], 'session': sha(session)}
        if not os.path.lexists(marker):
            require(not os.path.lexists(TEMP), 'unexpected temporary')
            store(marker, proof)
        require(json.loads(marker.read_bytes()) == proof and shutil.disk_usage(usb.MOUNT).free > info['size'],
                'changed preparation')
        u.idle()
        try:
            dev = u.switch(whole, part, guard, True)
            guard()
            require(u.snapshot(BEFORE, session, dev) == state and not os.path.lexists(OUT), 'changed medium')
            present = checked(TEMP, dev).st_size if os.path.lexists(TEMP) else None
            require((present or 0) <= info['size'], 'unexpected prefix size')
            hasher = hashlib.sha256()
            with source.open('rb') as inp, TEMP.open('x+b' if present is None else 'r+b', buffering=0) as dst:
                pos = 0
                while data := inp.read(2 << 20):
                    existing = min(len(data), max(0, (present or 0)-pos))
                    require(dst.read(existing) == data[:existing], 'other partial image')
                    require(dst.write(data[existing:]) == len(data)-existing, 'short sector cache write')
                    hasher.update(data)
                    pos += len(data)
                    if pos % (128 << 20) == 0 or pos == info['size']:
                        os.fsync(dst.fileno())
                        guard()
                        require(os.path.samestat(os.fstat(dst.fileno()), checked(TEMP, dev)), 'file changed')
                        print('System cache', pos >> 20, 'MiB', flush=True)
                require(pos == info['size'] and hasher.hexdigest() == info['sha256'], 'incomplete sector cache')
                st = os.fstat(dst.fileno())
            guard()
            require(os.path.samestat(st, checked(TEMP, dev)) and not os.path.lexists(OUT), 'renamed cache')
            TEMP.rename(OUT)
        finally:
            dev = u.switch(whole, part, guard, False)
    require(checked(OUT, dev).st_size == info['size'] and not os.path.lexists(TEMP)
            and sha(OUT) == info['sha256'], 'readback mismatch')
    guard()
    require(u.snapshot(BEFORE, session, dev) == state and usb.mounted(whole, part, False) == dev,
            'different attachment')
    print('System cache read back. Menu unchanged.')


if __name__ == '__main__':
    os.umask(0o077)
    with (u.media.WORK/'media.lock').open('a') as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        stage()
