"""Host-only verification of the fixed SystemOS and App images. No device, mount or boot path."""
import argparse
import ctypes
import hashlib
import json
import os
import plistlib
import stat
import struct
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

import apfs
import collection
import restore_member as archive
import runtime
import volume_auth
import volume_seal
import volumes
from r0 import CORE, require, sha, toml
from sources import ROOT, check

PAGE = 4096
RAW = volumes.ARTIFACTS/'SystemOS.raw.dmg'
SOURCE = archive.CACHE/volumes.PIN['SystemOS'][1]
EVIDENCE = ROOT/'evidence/cryptex.json'
APP_MODES = (0o400, 0o600, 0o644)


def page_table(reader, length, header, digest, identity, manifest):
    """Regenerate the external table independently of the original verifier. Bound all reads by signed dimensions."""
    count = length//PAGE
    require(0 < count <= 3538432 and length == count*PAGE and len(header) == 544 and header[:8] == b'VROOT01\0' and
            struct.unpack_from('<QQ', header, 24) == (length, count) and header[40:56] == identity and
            struct.unpack_from('<Q', header, 152) == (1,) and header[56:88].hex() == digest, 'raw policy fields')
    h256, h384, table = hashlib.sha256(), hashlib.sha384(), bytearray()
    zero, empty = bytes(PAGE), 0
    for start in range(0, length, archive.CHUNK):
        size = min(archive.CHUNK, length-start)
        slab = reader.read(size)
        require(len(slab) == size, 'short raw image')
        h256.update(slab)
        h384.update(slab)
        if not start:
            require(slab[32:36] == b'NXSB' and struct.unpack_from('<IQ', slab, 36) == (PAGE, count) and
                    slab[:8] == apfs.checksum(slab[:PAGE]), 'raw container identity or size')
        if start+size == length:
            require(slab[-512:-508] != b'koly', 'unexpected UDIF trailer')
        for pos in range(0, size, PAGE):
            page = slab[pos:pos+PAGE]
            empty += page == zero
            table.extend(hashlib.sha256(page).digest())
    require(not reader.read(1) and h256.hexdigest() == digest and h384.hexdigest() == manifest, 'raw SHA-256, Erase SHA-384 or EOF')
    require(len(table) == count*32 and hashlib.sha256(table).digest() == header[88:120], 'external table mismatch')
    return bytes(table), empty


def diskutil(*arguments):
    result = subprocess.run(['/usr/sbin/diskutil', 'image', *arguments], stdin=subprocess.DEVNULL,
                            capture_output=True, check=True, timeout=360)
    return plistlib.loads(result.stdout)


def export_raw(stage, length):
    """Only for missing SystemOS.raw.dmg. Never convert in-place, attach an image, or accept a device argument."""
    require(os.geteuid() != 0 and stage.name == RAW.name and stage.parent.parent == RAW.parent and
            stage.parent.resolve(strict=True) == stage.parent and stage.parent.name.startswith('cryptex-') and
            not stage.exists() and not stage.is_symlink() and not RAW.exists() and not RAW.is_symlink(), 'raw export path')
    archive.room(stage.parent, length+(1 << 30))
    info = diskutil('info', '--plist', '--stdinpassphrase', SOURCE)
    require(info['Image Format'] == 'RAW' and info['Size Info']['Total Bytes'] == length and
            info['Size Info']['Sector Count']*512 == length, 'unexpected disk image view')
    result = diskutil('create', 'from', '--format', 'RAW', '--plist', '--stdinpassphrase', SOURCE, stage)
    meta = stage.lstat()
    require(Path(result['image-path']) == stage and stat.S_ISREG(meta.st_mode) and meta.st_uid == os.getuid() and
            meta.st_nlink == 1 and meta.st_size == length, 'unexpected diskutil output')
    with os.fdopen(os.open(stage, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as file:
        require(os.path.samestat(os.fstat(file.fileno()), meta), 'changed exported image')
        os.fchmod(file.fileno(), 0o400)
    return stage


def controls(tmp, lib, folder, header, table, file, image):
    """Exercise the unmodified C rejection paths on copies. Only the explicit policy consumer binds UUIDs."""
    from unixnu.root_policies import View
    key = (folder/'trusted-key.bin').read_bytes()
    require(len(key) == 395, 'anchor size')
    block = lib.vr_host_block
    block.argtypes = [ctypes.POINTER(View), ctypes.c_uint64, ctypes.c_void_p, ctypes.c_size_t]
    block.restype = ctypes.c_int
    auth = lib.vr_host_open
    auth.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_uint64, ctypes.POINTER(View)]
    auth.restype = ctypes.c_int
    envelope = header+table
    view = View()
    results = {}
    for case, at, expected in [('signature', 160, 3), ('last_table_byte', len(envelope)-1, 4), ('newer_generation', None, 1)]:
        test = bytearray(envelope)
        if at is not None:
            test[at] ^= 1
        rc = auth(bytes(test), len(test), key, 1 if at is not None else 2, ctypes.byref(view))
        require(rc == expected and not any(bytes(view)), 'unexpected policy acceptance: '+case)
        results[case] = rc
    require(auth(envelope, len(envelope), key, 1, ctypes.byref(view)) == 0 and view.hashes and
            view.block_count*32 == len(table) and bytes(view.volume_uuid) == header[40:56], 'valid control failed')
    last = view.block_count-1
    page = os.pread(file.fileno(), PAGE, last*PAGE)
    require(len(page) == PAGE and block(ctypes.byref(view), last, page, PAGE) == 0, 'last page positive control')
    results['last_block_byte'] = block(ctypes.byref(view), last, page[:-1]+bytes([page[-1] ^ 1]), PAGE)
    results['past_end'] = block(ctypes.byref(view), last+1, page, PAGE)
    require(results['last_block_byte'] == results['past_end'] == 5, 'block negative controls')
    output = folder/'wrong-identity.json'
    foreign = uuid.UUID(bytes=bytes([header[40] ^ 1])+header[41:56])
    result = subprocess.run([sys.executable, '-B', check('VerifiedRoot')/'tools/verify_image.py', '--image', image,
                             '--library', tmp/'host/verified-root.dylib',
                             '--trusted-key', folder/'trusted-key.bin', '--manifest', folder/'manifest.bin',
                             '--volume-uuid', str(foreign), '--minimum-generation', '1', '--output', output],
                            check=False, capture_output=True, timeout=45)
    require(result.returncode == 1 and not output.exists() and result.stderr.strip() ==
            b'Real manifest authentication or authorized volume identity failed', 'foreign UUID negative control')
    return {**results, 'foreign_uuid_rejected': True}


def verified_blocks(tmp, profile, lib, signed, label, image, file):
    """Common reference verification. Caller holds the checked inode open through filesystem inspection."""
    require(label in runtime.WINDOWS and os.path.samestat(os.fstat(file.fileno()), image.lstat()), 'wrong verification input')
    source = runtime.POLICIES/label
    header = (source/'manifest.header.bin').read_bytes()
    size = signed[label]['image_bytes']
    identity = uuid.UUID(profile['root'][label.lower()+'_volume_uuid']).bytes
    digest = profile['root'][label.lower()+'_image_sha256']
    manifest = volumes.PIN[label][-1]
    require(hashlib.sha256(header).hexdigest() == signed[label]['signed_header_sha256'], 'changed signed header')
    table, empty = page_table(file, size, header, digest, identity, manifest)
    folder = volumes.verify_original(tmp, lib, label, image, header, table, profile)
    verified = json.loads((folder/'verification.json').read_text())
    require(len(table) == signed[label]['table_bytes_required'] and verified['generation'] == 1 and
            verified['blocks_verified']*PAGE == size, 'block verification coverage')
    negative = controls(tmp, lib, folder, header, table, file, image)
    envelope = header+table
    require((folder/'hashes.bin').read_bytes() == table and (folder/'manifest.bin').read_bytes() == envelope,
            'authenticated table and envelope differ')
    result = {'image_sha256': digest, 'image_bytes': size, 'image_and_erase_sha384': manifest, 'all_zero_blocks': empty,
              'blocks_verified_c': verified['blocks_verified'], 'generation': verified['generation'],
              'signed_header_sha256': signed[label]['signed_header_sha256'], 'table_bytes': len(table),
              'table_sha256': header[88:120].hex(), 'envelope_bytes': len(envelope),
              'envelope_sha256': hashlib.sha256(envelope).hexdigest(), 'envelope_sha384': hashlib.sha384(envelope).hexdigest(),
              'controls': negative}
    return result, {label+'.vroot': table, label+'.manifest': envelope}


def verify(tmp, profile, lib, signed, label, image, root):
    require(label in ('App', 'SystemOS'), 'cryptex only')
    identity = uuid.UUID(profile['root'][label.lower()+'_volume_uuid']).bytes
    with archive.checked_file(image, signed[label]['image_bytes'], APP_MODES if label == 'App' else (0o400,)) as file:
        result, artifacts = verified_blocks(tmp, profile, lib, signed, label, image, file)
        result['apfs'] = volume_seal.inspect_image(file, artifacts[label+'.vroot'], label, identity, root)
    return result, artifacts


def policies(tmp, artifacts, prepare, *, os_volume=False):
    """Only publish missing files for the designated volume, never replace earlier inputs."""
    allowed = ('OS.vroot', 'OS.manifest') if os_volume else ('SystemOS.vroot', 'SystemOS.manifest', 'App.vroot', 'App.manifest')
    pending = []
    for name, data in artifacts.items():
        path = volumes.ARTIFACTS/name
        require(name in allowed and not path.is_symlink(), 'unexpected policy path')
        if path.exists():
            with archive.checked_file(path, len(data), APP_MODES if name.startswith('App.') else (0o400,)) as file:
                require(file.read(len(data)+1) == data, 'stored policy changed: '+name)
        else:
            require(prepare and not name.startswith('App.'), 'missing policy: '+name)
            if os_volume:
                archive.room(tmp, len(data)+(128 << 20))
            stage = tmp/name
            with stage.open('xb') as file:
                require(file.write(data) == len(data), 'short policy write')
                file.flush()
                os.fsync(file.fileno())
                os.fchmod(file.fileno(), 0o400)
            pending.append((stage, path))
    for stage, path in pending:
        os.link(stage, path)
        stage.unlink()
        with archive.checked_file(path, len(artifacts[path.name])) as file:
            require(file.read() == artifacts[path.name], 'policy readback')


def audit(profile, prepare, refresh):
    require(volumes.ARTIFACTS.resolve(strict=True) == volumes.ARTIFACTS and not RAW.is_symlink(), 'reference paths')
    archive.room(volumes.ARTIFACTS, 256 << 20)
    source = volumes.metadata(profile, False)['SystemOS']
    _, crc, digest, pin = archive.MEMBERS['SystemOS']
    with tempfile.TemporaryDirectory(dir=volumes.ARTIFACTS, prefix='cryptex-') as work:
        tmp = Path(work)
        metadata, roots = volume_auth.audit(profile, refresh)
        lib, provider = runtime.host_provider(tmp)
        signed, anchor = runtime.reference_headers(lib)
        image = RAW
        with archive.checked_file(SOURCE, source['bytes']) as file:
            require(archive.stream(file, source['bytes'], crc, pin) == digest, 'unexpected SystemOS archive')
            if not RAW.exists():
                require(prepare, 'missing SystemOS; use --prepare after verifying its archive')
                image = export_raw(tmp/RAW.name, signed['SystemOS']['image_bytes'])
        results, artifacts = {}, {}
        for label, path in [('App', volumes.APP), ('SystemOS', image)]:
            report, data = verify(tmp, profile, lib, signed, label, path, roots[label])
            results[label] = report
            artifacts.update(data)
        require(len({roots[label] for label in results}) == 2, 'cryptex root alias')
        if image != RAW:
            os.link(image, RAW)
            image.unlink()
        policies(tmp, artifacts, prepare)
    return {'build': collection.CACHE.name, 'host_only': True, 'boot_root_authenticated': False, 'os_image_verified': False,
            'provider': provider, 'reference_anchor_sha256': anchor, 'archive_sha256': digest,
            'upstream_verifier_sha256': sha(check('VerifiedRoot')/'tools/verify_image.py'),
            'metadata': metadata, 'images': results,
            'scope': 'Two original cryptex images only. Byte identity, reference RSA and APFS integrity, not personalization, '
                     'canonical OS reconstruction, installation trust, root authentication or user execution.'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--prepare', action='store_true', help='create missing RAW and SystemOS policy files only')
    parser.add_argument('--refresh-metadata', action='store_true', help='check pinned IPSW identities and fetch missing metadata')
    parser.add_argument('--record', action='store_true')
    args = parser.parse_args()
    require(not args.record or args.refresh_metadata, 'record requires a new comparison to the restore metadata')
    for name in ('core', 'sheng', 'VerifiedRoot'):
        check(name)
    sys.path.insert(0, str(CORE/'scripts'))
    report = audit(toml(collection.PROFILE), args.prepare, args.refresh_metadata)
    text = json.dumps(report, indent=2, sort_keys=True)+'\n'
    if args.record:
        EVIDENCE.write_text(text)
    require(EVIDENCE.read_text() == text, 'cryptex evidence drift')
    for label, result in report['images'].items():
        tree = result['apfs']
        print('PASS:', label, result['blocks_verified_c'], 'blocks,', tree['metadata_tree_nodes'], 'hashed tree nodes,',
              tree['file_info']['hashes'], 'file-info checks; host only')


if __name__ == '__main__':
    main()
