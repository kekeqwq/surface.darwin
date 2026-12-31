"""Prepare only the Apple 26C91 recovery APFS extent for the Surface boot medium.

The full installed disk stays separate. The original Apple root and trust cache
are checked against BuildManifest before examining any recovery files.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import plistlib
import shutil
import struct
import sys
import tempfile
from uuid import UUID
import zlib

import apfs_checkpoint as ck
from denali_26c91_ipsw import WORK, BASE, VERSION, BUILD, MEMBERS, RECOVERY, private, sha
from denali_26c91_images import apple_image, PLIST
from denali_protection_evidence import record
import os_startup
from r0 import require
from sources import ROOT
import volume_files as vf
import volume_seal as seal

SOURCE = BASE/'recovery'
RAW = WORK/'BaseSystem.raw.dmg'
RAW_DIGEST = '7df9989b18179a0abac5e2a61f2c70c3d7971b0b410c365e4481fe140d450dd8'
RAW_SIZE = 1847628288
OFFSET, BLOCKS = 40*512, 451072
SIZE = BLOCKS*4096
DIGEST = '193f66f2e31239629b5368b0174c240faa9dcf459a75b0f16948338f93def022'
REPORT = ROOT/'evidence/denali-26c91-recovery.json'
DISK = 'Y91BASE.BIN'
FILES = ('System/Library/CoreServices/SystemVersion.plist', 'sbin/launchd', 'usr/lib/dyld',
         'usr/sbin/diskutil', 'System/Library/PrivateFrameworks/SkyLight.framework/Versions/A/Resources/WindowServer',
         'System/Installation/CDIS/Recovery Springboard.app/Contents/MacOS/Recovery Springboard',
         'System/Applications/Utilities/Disk Utility.app/Contents/MacOS/Disk Utility',
         'System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal',
         'Install macOS 27 Golden Gate.app/Contents/MacOS/InstallAssistant',
         'System/Library/dyld/dyld_shared_cache_arm64e')


def metadata(*, full_record=False):
    import collection
    sys.path.insert(0, str(collection.CORE/'scripts'))
    from unixnu.ipsw import im4p_payload
    index = SOURCE/'recovery-members.json'
    require(sha(index) == MEMBERS and sha(BASE/'BuildManifest.plist') == PLIST, 'wrong release metadata')
    entries = json.loads(index.read_bytes())
    manifest = plistlib.loads((BASE/'BuildManifest.plist').read_bytes())
    cfg = [b['Manifest'] for b in manifest['BuildIdentities']
           if b['Info']['DeviceClass'] == 'vma2macosap' and b['Info']['RestoreBehavior'] == 'Erase']
    require(cfg and (manifest['ProductVersion'], manifest['ProductBuildVersion']) == (VERSION, BUILD),
            'wrong platform or release')
    for key in ('BaseSystem', 'BaseSystemVolume', 'Ap,BaseSystemTrustCache'):
        doc = entries[key]
        require(all(i[key]['Info']['Path'] == doc['path'] and i[key]['Digest'].hex() == doc['sha384']
                    for i in cfg), 'different Apple identity')
    def payload(key):
        doc = entries[key]
        p = SOURCE/Path(doc['path']).name
        require(0 < private(p).st_size == doc['bytes'] < 65536, 'component bounds')
        raw = p.read_bytes()
        require(hashlib.sha384(raw).hexdigest() == doc['sha384'], 'recovery manifest member mismatch')
        return im4p_payload(raw)
    root = payload('BaseSystemVolume')
    trust = payload('Ap,BaseSystemTrustCache')
    require(len(root) == 208 and struct.unpack_from('<4I', root) == (2, 0, 1, 32), 'APFS root record')
    version, count = struct.unpack_from('<I16xI', trust)
    require(version == 2 and len(trust) == 24+count*24 == 26736, 'Apple recovery trust cache')
    return entries, (root if full_record else root[16:48]), trust


def prepare(entries):
    if not os.path.lexists(RAW):
        src = SOURCE/entries['BaseSystem']['path']
        require(private(src).st_size == entries['BaseSystem']['bytes'] and sha(src) == RECOVERY,
                'missing pinned BaseSystem archive')
        info = apple_image('info', '--plist', '--stdinpassphrase', src)
        require(info['Image Format'] == 'UDRO' and info['Size Info']['Total Bytes'] == RAW_SIZE and
                shutil.disk_usage(WORK).free > RAW_SIZE + (3 << 30), 'unexpected recovery image or low space')
        with tempfile.TemporaryDirectory(dir=WORK) as name:
            out = Path(name)/RAW.name
            result = apple_image('create', 'from', '--format', 'RAW', '--plist', '--stdinpassphrase', src, out)
            require(Path(result['image-path']) == out and private(out).st_size == RAW_SIZE and
                    sha(out) == RAW_DIGEST and not os.path.lexists(RAW), 'unexpected raw image')
            out.chmod(0o400)
            out.rename(RAW)
    require(private(RAW).st_size == RAW_SIZE and sha(RAW) == RAW_DIGEST, 'changed recovery image')


def verify_table(f):
    last = RAW_SIZE//512 - 1

    def table(a, b):
        h = os.pread(f.fileno(), 512, a*512)
        require(h[:8] == b'EFI PART' and struct.unpack_from('<II', h, 8) == (65536, 92)
                and struct.unpack_from('<QQ', h, 24) == (a, b) and
                struct.unpack_from('<I', h, 16)[0] == zlib.crc32(h[:16]+bytes(4)+h[20:92]), 'bad GPT header')
        start, count, stride, crc = struct.unpack_from('<QIII', h, 72)
        require((start, count, stride) == (2 if a == 1 else last-32, 128, 128), 'recovery GPT geometry')
        rows = os.pread(f.fileno(), 16384, 512*start)
        require(len(rows) == 16384 and zlib.crc32(rows) == crc and not any(rows[128:]), 'recovery GPT table')
        return rows, h[40:72]
    primary = table(1, last)
    require(primary == table(last, 1), 'recovery GPT disagreement')
    rows = primary[0]
    require(UUID(bytes_le=rows[:16]) == UUID('7c3457ef-0000-11aa-aa11-00306543ecac') and
            struct.unpack_from('<QQ', rows, 32) == (40, 3608615) and
            3608616*512 == OFFSET+SIZE == (last-32)*512, 'recovery extent')
    f.seek(OFFSET)
    digest = hashlib.sha256()
    for pos in range(0, SIZE, 4 << 20):
        data = f.read(min(SIZE-pos, 4 << 20))
        require(len(data) == min(SIZE-pos, 4 << 20), 'short recovery extent')
        digest.update(data)
    require(digest.hexdigest() == DIGEST, 'wrong recovery APFS bytes')


def catalog(f, root):
    def read(block):
        require(0 <= block < BLOCKS, 'recovery APFS address')
        return os.pread(f.fileno(), 4096, OFFSET+block*4096)

    nx = ck.parse_nx(read(0), BLOCKS)
    require(nx.xid == 94 and ck.parse_nx(read(ck.active(nx.descriptors)[-1]), BLOCKS) == nx, 'checkpoint')
    oid, = nx.fs_oids
    volume = seal.mapped(read, seal.omap(read, nx.omap, nx.xid, BLOCKS), oid, 13)
    require(volume[32:36] == b'APSB' and struct.unpack_from('<H', volume, 964)[0] == 1
            and seal.u64(volume, 56) & 32 and not seal.u64(volume, 216), 'recovery volume')
    objects = seal.omap(read, seal.u64(volume, 128), nx.xid, BLOCKS)
    meta = seal.mapped(read, objects, seal.u64(volume, 1024), 30)
    seal.integrity(meta, root)
    extents = seal.physical_tree(read, seal.u64(volume, 1032), nx.xid, 31)
    dirs, files, report = seal.catalog(read, objects, seal.u64(volume, 136), root)
    runs, allocation = vf.extent_index(extents, BLOCKS)
    decoder = os_startup.decoder()
    samples = {}
    for name in FILES:
        inode = 2
        for part in name.split('/'):
            inode, kind = dirs[inode, part]
        require(kind == 8 and files.inodes[inode][81] >> 4 == 8, 'recovery file type')
        codec, stream, stored, alloc, size = vf.file_info(files.inodes[inode], files.attrs.get(inode, {}),
                                                         os_volume=True)
        require(0 < size <= 8 << 20 and codec in ('plain', 'lzvn') and
                alloc == allocation[stream] == vf.page_size(stored), 'unsupported recovery file')
        chunks = list(vf.chunks(read, runs[stream], stored, size, decoder if codec == 'lzvn' else None,
                                lzvn=codec == 'lzvn'))
        first = vf.compare(chunks, files.hashes[stream], size)
        data = b''.join(chunks)
        if name == FILES[0]:
            doc = plistlib.loads(data)
            require((doc['ProductName'], doc['ProductVersion'], doc['ProductBuildVersion'])
                    == ('macOS', VERSION, BUILD), 'wrong BaseSystem version')
        elif name == FILES[-1]:
            require(first[:16].rstrip(b'\0 ') == b'dyld_v1  arm64e', 'wrong dyld cache')
        else:
            require(first[:8] == bytes.fromhex('cffaedfe0c000001'), 'not ARM64 Mach-O')
        samples['/'+name] = {'bytes': size, 'sha256': hashlib.sha256(data).hexdigest()}
    return report, samples


def inventory():
    entries, root, trust = metadata()
    prepare(entries)
    with RAW.open('rb') as f:
        verify_table(f)
        report, samples = catalog(f, root)
    record(REPORT, {'version': VERSION, 'build': BUILD, 'origin': entries['BaseSystem']['path'],
                    'archive_sha256': RECOVERY, 'manifest_sha256': PLIST, 'raw_disk_sha256': RAW_DIGEST,
                    'gpt_checked': True, 'apfs_offset': OFFSET, 'apfs_bytes': SIZE, 'apfs_sha256': DIGEST,
                    'apple_trustcache_entries': (len(trust)-24)//24,
                    'catalog_root_matches_manifest_member': True, 'catalog': report,
                    'verified_samples': samples, 'all_file_contents_verified': False,
                    'personalized_boot_verified': False, 'surface_boot': False, 'surface_write': False,
                    'installer_ui_observed': False, 'reader_sha256': sha(Path(__file__))})


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--prepare', action='store_true', required=True)
    parser.parse_args()
    os.umask(0o077)
    inventory()
