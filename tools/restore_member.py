"""Verify a pinned restore archive as opaque bytes. No mount, keys, extraction of plaintext or installation."""
import argparse
import hashlib
import json
import os
import shutil
import stat
import sys
import tempfile
import zlib
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import collection
import volumes
from r0 import CORE, require, toml
from sources import ROOT, check

# Keep large members out of both Ipsw.extract's implicit cache and the raw-image directory.
CACHE = volumes.ARTIFACTS/'archive'
# Independent whole-archive fingerprints from exact member-only HTTPS ranges, not Apple authentication.
# In particular, the Erase Digest is NOT the SHA-384 of the stored SystemOS archive.
MEMBERS = {'SystemOS': (2005804050, 0xae9d2e86,
                        '00f80636bede8b709d0f6342ebefef3ec25ac43b3db03e544f4ccf692ada736d',
                        '5852428fc79b8006c4dbfe624ee2a1414fbcd5f4b43437d7ae986e1d07b17f693926f5ad2113b14098b1df833e2206ad')}
CHUNK = 8 << 20
RESERVE = 12 << 30


def room(folder, remaining):
    require(remaining >= 0 and shutil.disk_usage(folder).free > RESERVE+remaining, 'insufficient archive workspace')


def stream(reader, length, crc, pin, target=None):
    """Hash exactly one stored ZIP payload; never use Path.read_bytes for a multi-GiB member."""
    require(length >= 4, 'invalid archive length')
    digest, extra, checksum, done = hashlib.sha384(), hashlib.sha256(), 0, 0
    while done < length:
        size = min(CHUNK, length-done)
        part = reader.read(size)
        require(len(part) == size and (done or part.startswith(b'AEA1')), 'wrong archive type or short member')
        digest.update(part)
        extra.update(part)
        checksum = zlib.crc32(part, checksum)
        if target is not None:
            room(CACHE, length-done)
            require(target.write(part) == size, 'short archive write')
        done += size
        if target is not None and (done == length or not done % (256 << 20)):
            print('archive bytes', done, '/', length, flush=True)
    require(not reader.read(1), 'archive longer than advertised')
    require(checksum == crc, 'restore archive ZIP CRC')
    require(digest.hexdigest() == pin, 'whole-archive SHA-384 differs from independent ranges')
    return extra.hexdigest()


@contextmanager
def checked_file(path, length, modes=(0o400,)):
    """Hold the regular file open across all reads and reject replacement or in-place changes."""
    require(path.parent.resolve(strict=True) == path.parent, 'unexpected cache directory or symlink')
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_size == length and info.st_nlink == 1 and
            stat.S_IMODE(info.st_mode) in modes and info.st_uid == os.getuid(), 'expected a private regular cache entry')
    def unchanged(meta):
        return (os.path.samestat(info, meta) and meta.st_size == length and info.st_mtime_ns == meta.st_mtime_ns and
                info.st_ctime_ns == meta.st_ctime_ns and meta.st_nlink == 1 and meta.st_mode == info.st_mode)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as reader:
        require(unchanged(os.fstat(reader.fileno())), 'changed cache identity')
        yield reader
        require(unchanged(os.fstat(reader.fileno())) and unchanged(path.lstat()), 'cache changed during verification')


def local(path, length, crc, pin):
    with checked_file(path, length) as reader:
        return stream(reader, length, crc, pin)


def fetch(profile, label, path):
    from unixnu.ipsw import Ipsw
    _, name, length, _, _, _ = volumes.PIN[label]
    offset, crc, sha256, pin = MEMBERS[label]
    require(path == CACHE/name and not path.is_symlink(), 'unexpected cache path')
    src = Ipsw(SimpleNamespace(board=profile, out_root=ROOT/'build'), profile['ipsw']['url'])
    try:
        volumes.check_members(src)
        entry = src.zip.getinfo(name)
        require((entry.header_offset, entry.CRC, entry.flag_bits, entry.compress_type) == (offset, crc, 0, 0),
                'unexpected stored member identity')
        if path.exists():
            return  # caller always hashes the complete file, regardless of size or any sidecar
        room(CACHE, length)
        with tempfile.TemporaryDirectory(dir=CACHE) as temp:
            stage = Path(temp)/name
            with src.zip.open(entry) as reader, stage.open('xb') as writer:
                start = src.stream.tell()
                require(offset+30+len(name) <= start < offset+65536 and start+length <= src.stream.size, 'ZIP payload range')
                with src.stream.prefetch(start, length, 3):
                    result = stream(reader, length, crc, pin, writer)
                require(result == sha256, 'archive SHA-256 differs from independent ranges')
                writer.flush()
                os.fsync(writer.fileno())
                os.fchmod(writer.fileno(), 0o400)
            os.link(stage, path)  # publish only after checking the pinned digest; cannot replace an existing file
            return result
    finally:
        src.zip.close()
        src.stream.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('member', choices=MEMBERS)
    parser.add_argument('--fetch', action='store_true', help='refresh Erase metadata and fetch only the named archive if absent')
    parser.add_argument('--record', action='store_true')
    args = parser.parse_args()
    require(not args.record or args.fetch, 'record requires a fresh comparison to the Erase manifest')
    check('core')
    sys.path.insert(0, str(CORE/'scripts'))
    profile = toml(collection.PROFILE)
    label = args.member
    item = volumes.metadata(profile, False)[label]
    _, crc, sha256, pin = MEMBERS[label]
    path = CACHE/item['name']
    require(CACHE.resolve() == CACHE and CACHE.parent.is_dir(), 'expected the existing reference workspace')
    remote = None
    if args.fetch:
        CACHE.mkdir(mode=0o700, exist_ok=True)
        remote = fetch(profile, label, path)
    require(path.is_file(), 'missing archive; use --fetch with sufficient space')
    result = local(path, item['bytes'], crc, pin)
    require(result == sha256 and (remote is None or remote == result), 'archive readback differs from stream')
    report = {'build': collection.CACHE.name, 'volume': label, 'archive': item, 'archive_sha256': result,
              'archive_sha384': pin, 'manifest_matches_archive_sha384': pin == item['manifest_sha384'],
              'zip_crc32': f'{crc:08x}', 'raw_verified': False, 'boot_root_authenticated': False,
              'scope': 'Opaque AEA matches separate HTTPS reads, not the Erase digest. No raw volume or boot authority.'}
    text = json.dumps(report, sort_keys=True, indent=2)+'\n'
    evidence = ROOT/'evidence'/('archive-'+label+'.json')
    if args.record:
        evidence.write_text(text)
    require(evidence.read_text() == text, 'restore archive evidence drift')
    print('PASS:', label, item['bytes'], 'archive bytes, ZIP CRC and independent fingerprints only;',
          'Erase digest matches archive:', report['manifest_matches_archive_sha384'])


if __name__ == '__main__':
    main()
