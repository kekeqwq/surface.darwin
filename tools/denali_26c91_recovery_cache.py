"""Verify the complete IPSW, restore missing Y91 inputs or remove just the duplicate BaseSystem archive."""
import argparse
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import plistlib
import tempfile
import zipfile

import denali_26c91_ipsw as archive
from denali_26c91_apple import private_folder
from denali_protection_evidence import record
from r0 import require
from sources import ROOT

CACHE = archive.BASE/'recovery'
OUTPUT = ROOT/'evidence/denali-26c91-ipsw.json'
ITEMS = ('BaseSystem', 'Ap,BaseSystemTrustCache', 'BaseSystemVolume')


def index(z, manifest):
    p = plistlib.loads(manifest)
    cfg = [b['Manifest'] for b in p['BuildIdentities']
           if b['Info']['DeviceClass'] == 'vma2macosap' and b['Info']['RestoreBehavior'] == 'Erase']
    require(cfg and (p['ProductVersion'], p['ProductBuildVersion']) == (archive.VERSION, archive.BUILD),
            'unexpected Apple identity')
    names = z.namelist()
    result = {}
    for key in ITEMS:
        name = cfg[0][key]['Info']['Path']
        digest = cfg[0][key]['Digest']
        require(names.count(name) == 1 and all(b[key]['Info']['Path'] == name and b[key]['Digest'] == digest
                                               for b in cfg), 'inconsistent ZIP/Apple manifest')
        f = z.getinfo(name)
        result[key] = {'path': name, 'bytes': f.file_size, 'compressed': f.compress_size,
                       'offset': f.header_offset, 'crc32': f'{f.CRC:08x}', 'sha384': digest.hex(),
                       'method': f.compress_type}
    data = (json.dumps(result, indent=2)+'\n').encode()
    require(hashlib.sha256(data).hexdigest() == archive.MEMBERS, 'different Recovery metadata')
    return result, data


def ensure(path, stream, length, algo, digest, restore):
    # Do not trust or overwrite conflicting files. Publish only a complete checked extraction.
    def check_local():
        info = archive.private(path)
        with path.open('rb') as f:
            require(info.st_size == length and hashlib.file_digest(f, algo).hexdigest() == digest,
                    'cache conflict: '+path.name)
        return info

    before = check_local() if os.path.lexists(path) else None
    temp = None
    try:
        if restore and before is None:
            temp = tempfile.NamedTemporaryFile(dir=path.parent, delete=False)
        hash_value = hashlib.new(algo)
        seen = 0
        while chunk := stream.read(4 << 20):
            seen += len(chunk)
            require(seen <= length, 'unexpected member size')
            hash_value.update(chunk)
            if temp is not None:
                require(temp.write(chunk) == len(chunk), 'short extraction')
        require(seen == length and hash_value.hexdigest() == digest, 'ZIP member mismatch')
        if temp is not None:
            temp.flush()
            os.fsync(temp.fileno())
            temp.close()
            os.link(temp.name, path)
            os.unlink(temp.name)
            check_local()
        return before
    finally:
        if temp is not None:
            temp.close()
            Path(temp.name).unlink(missing_ok=True)


def verify(action):
    disk = archive.DISK
    original = archive.private(disk)
    require(not original.st_mode & 0o222, 'unfinished restore archive')
    print('Checking full Apple IPSW, manifest and Recovery members.', flush=True)
    archive.check()
    restore = action == 'restore'
    if restore:
        archive.BASE.mkdir(parents=True, exist_ok=True, mode=0o700)
        CACHE.mkdir(exist_ok=True, mode=0o700)
    for d in (archive.BASE, CACHE):
        if os.path.lexists(d):
            private_folder(d)
    with zipfile.ZipFile(disk) as z:
        manifest = z.read('BuildManifest.plist')
        entries, metadata = index(z, manifest)
        ensure(archive.BASE/'BuildManifest.plist', io.BytesIO(manifest), len(manifest),
               'sha256', archive.src.PLIST, restore)
        ensure(CACHE/'recovery-members.json', io.BytesIO(metadata), len(metadata),
               'sha256', archive.MEMBERS, restore)
        for key in ITEMS:
            item = entries[key]
            dest = CACHE/Path(item['path']).name
            # BuildManifest describes the unwrapped disk. The ZIP member is AEA-wrapped;
            # compare that member with its independent archive digest and the ZIP CRC.
            algo, digest = ('sha256', archive.RECOVERY) if key == 'BaseSystem' else ('sha384', item['sha384'])
            with z.open(item['path']) as stream:
                before = ensure(dest, stream, item['bytes'], algo, digest, restore)
            if key == 'BaseSystem':
                duplicate, st = dest, before
            print('Checked', key, item['bytes'], flush=True)
    current = archive.private(disk)
    require(os.path.samestat(original, current) and original.st_size == current.st_size and
            original.st_mtime_ns == current.st_mtime_ns and original.st_mode == current.st_mode, 'IPSW changed')
    if action == 'prune-duplicate' and st is not None:
        require(archive.private(duplicate) == st and duplicate.name == '022-22616-092.dmg.aea',
                'duplicate changed')
        duplicate.unlink()
        print('Removed only duplicate BaseSystem cache:', st.st_size, 'bytes', flush=True)
    record(OUTPUT, {'version': archive.VERSION, 'build': archive.BUILD, 'url': archive.URL,
                    'bytes': archive.SIZE, 'sha256': archive.DIGEST, 'manifest_sha256': archive.src.PLIST,
                    'recovery_index_sha256': archive.MEMBERS, 'base_system_aea_sha256': archive.RECOVERY,
                    'recovery_zip_crc_checked': list(ITEMS),
                    'manifest_member_sha384_checked': list(ITEMS[1:]),
                    'apple_install_completed_by_this_step': False, 'surface_write': False})


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('action', choices=('verify', 'restore', 'prune-duplicate'))
    args = parser.parse_args()
    os.umask(0o077)
    require(os.geteuid(), 'owner only')
    private_folder(archive.WORK)
    with (archive.WORK/'download.lock').open('a') as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        verify(args.action)
