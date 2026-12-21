"""Recover only the fixed OS as a private ordinary file. No attach, mount, key input or user-specified paths.

The immutable source is the pinned remote ZIP member, never a local archive. An exclusive disposable
spool is filled and completely checked twice, then progressively retired while diskutil exports a
separate candidate. Progress does NOT prove a prefix is no longer needed. Any reread of a retired
range can fail the conversion; do not trust the candidate until both whole-image pins have matched.
"""
import argparse
import fcntl
import hashlib
import json
import os
import plistlib
import re
import selectors
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
import zlib
from pathlib import Path
from types import SimpleNamespace

import collection
import cryptex
import restore_member as archive
import volume_auth
import volumes
from r0 import CORE, require, toml
from sources import ROOT, check
from volumes import ARTIFACTS, MIB

RAW = ARTIFACTS/'OS.raw.dmg'
REPORT = ROOT/'evidence/OS-export.json'
NAME, STORED = volumes.PIN['OS'][1:3]
LENGTH = 14493417472
OFFSET, CRC = 4790822028, 0x52d83cc7
URL_ID = '38236963104960c1c060ebb9a7f50f2f183cdaa4a8c21d34b62db4811ff7713c'
# Independent member-only HTTPS pass; unlike the ZIP CRC these aren't supplied by the remote archive.
STORED_256 = 'b7dbb5c6c3ee18ba43fcccb2e865aee008e4388f634bcfbd611b93bf9907d434'
STORED_384 = 'db7064d60229229b2e555d6facf4349c0974aa82c64dc506acb2f077e3b5b033dd6fb0a685a45e5c8ab0c1e554c1f5ef'
INDEX_256 = '00e33e0fd465ce13e40e04da7ecf85dc3419e1644fe22a4eb2193bf8a7fc6059'
IMAGE_256 = '40d8282eb8650da9b4d7437a981764c48d47ee4bdc5b8b362248f25ecbce0e70'
QUANTUM, PAD = 16*MIB, 288*MIB
HEADROOM = 1792*MIB  # including progress granularity and possible growth of the VM swap pool
SLOT = 'temporary.dmg.aea'


def local_header():
    return (struct.pack('<4sHHHHHIIIHH', b'PK\x03\x04', 45, 0, 0, 19744, 13865, CRC, 0xffffffff, 0xffffffff, len(NAME), 20)
            +NAME.encode('ascii')+struct.pack('<HHQQ', 1, 16, STORED, STORED))


def member(src):
    volume_auth.identities(src)
    entry = src.zip.getinfo(NAME)
    require((entry.header_offset, entry.CRC, entry.flag_bits, entry.compress_type, entry.file_size, entry.compress_size) ==
            (OFFSET, CRC, 0, 0, STORED, STORED), 'stored OS ZIP identity')
    header = local_header()
    src.stream.seek(OFFSET)
    require(src.stream.read(len(header)) == header and src.stream.tell() == 4790822099 and
            min(e.header_offset for e in src.zip.infolist() if e.header_offset > OFFSET) == src.stream.tell()+STORED,
            'OS local ZIP64 header or member bounds')
    return entry


def fill(profile, spool):
    from unixnu.ipsw import Ipsw
    url = profile['ipsw']['url']
    require(hashlib.sha256(url.encode('ascii')).hexdigest() == URL_ID, 'unexpected IPSW URL')
    src = Ipsw(SimpleNamespace(board=profile, out_root=ROOT/'build'), url)
    try:
        with src.zip.open(member(src)) as reader:
            require(src.stream.tell() == OFFSET+len(local_header()), 'OS member offset')
            with src.stream.prefetch(src.stream.tell(), STORED, 4):
                require(archive.stream(reader, STORED, CRC, STORED_384, spool) == STORED_256, 'OS download SHA-256')
        spool.flush()
        os.fsync(spool.fileno())
    finally:
        src.zip.close()
        src.stream.close()


def readback(reader):
    whole, extra, index, crc = hashlib.sha256(), hashlib.sha384(), hashlib.sha256(), 0
    for offset in range(0, STORED, QUANTUM):
        part = reader.read(min(QUANTUM, STORED-offset))
        require(len(part) == min(QUANTUM, STORED-offset) and (offset or part.startswith(b'AEA1')), 'OS spool truncated')
        whole.update(part)
        extra.update(part)
        index.update(hashlib.sha256(part).digest())
        crc = zlib.crc32(part, crc)
    require(not reader.read(1) and crc == CRC and whole.hexdigest() == STORED_256 and extra.hexdigest() == STORED_384 and
            index.hexdigest() == INDEX_256, 'OS spool differs from the independent range pass')


def private(tmp):
    st = tmp.lstat()
    require(tmp.parent == ARTIFACTS and tmp.resolve(strict=True) == tmp and tmp.name.startswith('os-export-') and
            stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid() and stat.S_IMODE(st.st_mode) == 0o700,
            'private OS export directory required')


def cache_identity(tmp, fd, original):
    private(tmp)
    st = os.fstat(fd)
    require(stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o600 and st.st_nlink == 1 and st.st_uid == os.getuid()
            and st.st_size == STORED and os.path.samestat(original, st) and os.path.samestat(st, (tmp/SLOT).lstat()),
            'OS staging file changed')
    return st


def output(tmp, source):
    private(tmp)
    st = (tmp/RAW.name).lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid() and st.st_nlink == 1 and st.st_size == LENGTH and
            not os.path.samestat(source, st), 'not an isolated OS output')
    return st


def retire_limit(percent):
    # A space budget, NOT an AEA offset calculation. Keep the front, at least the remaining uncompressed
    # byte count plus slack at the tail, and freeze at 98%. A missed read invalidates the entire attempt.
    require(type(percent) is int and 0 <= percent <= 100, 'conversion progress bounds')
    keep = (LENGTH*(100-min(percent, 98))+99)//100+PAD
    return max(QUANTUM, (STORED-keep)//QUANTUM*QUANTUM)


def progress(log):
    require(len(log) <= 32768, 'oversized diskutil status')
    complete = [int(v) for v in re.findall(rb'\[(\d{1,3})% completed\]', log)]
    # Observed 43,42,43 on an intact SystemOS export. Do not act twice on a late notification.
    high = None
    for mark in complete:
        require(mark <= 100 and (high is None or (mark >= high-1 and high < 100)), 'unexpected diskutil progress')
        high = mark if high is None else max(high, mark)
    return high


def abort_cache(tmp, fd, original):
    # diskutil may delegate the work: killing the client and unlinking an open file does not reclaim it.
    # Release this job's disposable inode immediately without truncating a possible reader's mapping.
    cache_identity(tmp, fd, original)
    fcntl.fcntl(fd, 99, struct.pack('<IIqq', 0, 0, 0, STORED))
    os.fsync(fd)


def check_space(tmp, mark):
    free = shutil.disk_usage(tmp).free
    if free <= archive.RESERVE+512*MIB:
        print('low space at', mark, 'percent; free MiB', free//MIB)
        raise ValueError('export stopped before workspace reserve')


def convert(tmp, spool, original):
    fd = spool.fileno()
    cache_identity(tmp, fd, original)
    stage = tmp/RAW.name
    require(set(tmp.iterdir()) == {tmp/SLOT}, 'unexpected files in OS scratch directory')
    args = ['/usr/sbin/diskutil', 'image', 'create', 'from', '--format', 'RAW', '--plist', '--stdinpassphrase', tmp/SLOT, stage]
    log, reply = bytearray(), bytearray()
    last, pct, peak = QUANTUM, None, 0
    deadline = time.monotonic()+420
    # New writable scratch descriptor only. Never pass a cache/archive path, a device or the RAW target to fcntl.
    with subprocess.Popen(args, stdin=subprocess.DEVNULL, stderr=subprocess.PIPE, stdout=subprocess.PIPE, cwd=tmp) as proc:
        try:
            with selectors.DefaultSelector() as watcher:
                watcher.register(proc.stderr, selectors.EVENT_READ)
                watcher.register(proc.stdout, selectors.EVENT_READ)
                last_event = time.monotonic()
                while watcher.get_map():
                    events = watcher.select(0.25)
                    now = time.monotonic()
                    require(now < deadline and now-last_event < 60, 'diskutil timeout')
                    check_space(tmp, pct or 0)  # also while there are no progress notifications
                    if events:
                        last_event = now
                    for event, _ in events:
                        data = os.read(event.fd, 4096)
                        if not data:
                            watcher.unregister(event.fileobj)
                            continue
                        if event.fileobj is proc.stdout:
                            reply.extend(data)
                            require(len(reply) <= 4096, 'unexpected diskutil response')
                            continue
                        log.extend(data)
                        mark = progress(log)
                        if not mark or pct == mark:
                            continue
                        pct = mark
                        before = cache_identity(tmp, fd, original)
                        target = output(tmp, before)
                        peak = max(peak, (before.st_blocks+target.st_blocks)*512)
                        check_space(tmp, mark)
                        limit = retire_limit(mark)
                        require(QUANTUM <= last <= limit < STORED, 'OS spool reclamation bounds')
                        if limit > last:
                            # Darwin F_PUNCHHOLE, fpunchhole_t. The exclusive spool is discarded even on failure.
                            fcntl.fcntl(fd, 99, struct.pack('<IIqq', 0, 0, last, limit-last))
                            last = limit
                        if mark % 10 == 0:
                            print('export', mark, 'percent; retired MiB', (last-QUANTUM)//MIB,
                                  'free MiB', shutil.disk_usage(tmp).free//MIB, flush=True)
            status = proc.wait(timeout=20)
            print('diskutil status', status, 'progress', pct, 'sampled peak MiB', (peak+MIB-1)//MIB)
            require(status == 0 and pct == 100 and last == retire_limit(100) and
                    Path(plistlib.loads(bytes(reply))['image-path']) == stage, 'incomplete OS export')
        except BaseException:
            try:
                abort_cache(tmp, fd, original)
            finally:
                proc.kill()
                proc.wait(timeout=20)
            raise
    before = output(tmp, cache_identity(tmp, fd, original))
    require(set(tmp.iterdir()) == {tmp/SLOT, stage}, 'unexpected OS export output')
    with os.fdopen(os.open(stage, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as file:
        require(os.path.samestat(os.fstat(file.fileno()), before), 'OS candidate replacement')
        os.fsync(file.fileno())
        os.fchmod(file.fileno(), 0o400)
    return stage


def fingerprint(path):
    h, extra = hashlib.sha256(), hashlib.sha384()
    with archive.checked_file(path, LENGTH) as image:
        for offset in range(0, LENGTH, archive.CHUNK):
            part = image.read(min(archive.CHUNK, LENGTH-offset))
            require(len(part) == min(archive.CHUNK, LENGTH-offset), 'short OS read')
            h.update(part)
            extra.update(part)
        require(not image.read(1), 'long OS read')
    print('OS RAW SHA256', h.hexdigest(), 'SHA384', extra.hexdigest())
    require(h.hexdigest() == IMAGE_256 and extra.hexdigest() == volumes.PIN['OS'][-1], 'OS profile or Erase digest mismatch')
    return extra.hexdigest()


def acquire(profile):
    require(sys.platform == 'darwin' and os.geteuid() != 0 and ARTIFACTS.resolve(strict=True) == ARTIFACTS and
            archive.CACHE.resolve(strict=True) == archive.CACHE and ARTIFACTS.stat().st_dev == archive.CACHE.stat().st_dev and
            not RAW.exists() and not RAW.is_symlink(), 'existing OS, unexpected workspace or platform')
    archive.room(ARTIFACTS, LENGTH+HEADROOM)
    with tempfile.TemporaryDirectory(dir=ARTIFACTS, prefix='os-export-') as d:
        tmp = Path(d)
        private(tmp)
        with (tmp/SLOT).open('x+b') as spool:
            original = os.fstat(spool.fileno())
            require(original.st_size == 0 and original.st_nlink == 1, 'expected an exclusive empty spool')
            os.fchmod(spool.fileno(), 0o600)
            fill(profile, spool)
            cache_identity(tmp, spool.fileno(), original)
            with archive.checked_file(tmp/SLOT, STORED, (0o600,)) as reader:
                readback(reader)
                info = cryptex.diskutil('info', '--plist', '--stdinpassphrase', tmp/SLOT)
                size = info['Size Info']
                print('OS local view:', info['Image Format'], size['Total Bytes'], size['Sector Count'])
                require(info['Image Format'] == 'RAW' and size['Total Bytes'] == size['Sector Count']*512 == LENGTH,
                        'unexpected local OS view')
            archive.room(tmp, LENGTH-STORED+HEADROOM)
            stage = convert(tmp, spool, original)
        (tmp/SLOT).unlink()
        archive.room(tmp, 384*MIB)
        fingerprint(stage)
        os.link(stage, RAW)
        stage.unlink()


def audit(profile, fetch):
    item = volumes.metadata(profile, False)['OS']
    require(profile['root']['os_image_sha256'] == IMAGE_256 and STORED == 10880*MIB and LENGTH == 13822*MIB,
            'fixed OS only')
    if fetch:
        acquire(profile)
    return description(item, fingerprint(RAW))


def description(item, digest):
    return {'build': collection.CACHE.name, 'archive': item, 'zip_crc32': f'{CRC:08x}', 'archive_sha256': STORED_256,
            'archive_sha384': STORED_384, 'range_index_16mib_sha256': INDEX_256, 'image_sha256': IMAGE_256,
            'image_sha384': digest, 'image_bytes': LENGTH, 'manifest_matches_archive_sha384': STORED_384 == digest,
            'boot_root_authenticated': False, 'host_only': True,
            'scope': 'Fixed OS member and RAW export only. Offline verification rehashes the RAW, not the discarded spool. '
                     'No block verification, APFS checks, personalization, mounting or boot trust here.'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fetch', action='store_true', help='only for a missing OS.raw.dmg; no archive kept')
    parser.add_argument('--record', action='store_true')
    args = parser.parse_args()
    require(not args.record or args.fetch, 'record requires a new download, export and readback')
    check('core')
    sys.path.insert(0, str(CORE/'scripts'))
    report = audit(toml(collection.PROFILE), args.fetch)
    text = json.dumps(report, sort_keys=True, indent=2)+'\n'
    if args.record:
        REPORT.write_text(text)
    require(REPORT.read_text() == text, 'OS export evidence drift')
    print('PASS: OS RAW bytes match the profile and Erase Digest; not verified for boot')


if __name__ == '__main__':
    main()
