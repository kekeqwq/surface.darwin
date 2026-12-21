"""Check the pinned IPSW window geometry and App bytes. No system extraction, device node, mounting or installation."""
import argparse
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path
from types import SimpleNamespace

import apfs
import collection
import runtime
import storage
from r0 import CORE, require, sha, toml
from sources import ROOT, check

MIB = 1 << 20
PAGE = 4096
TOTAL_IPSW = 27206093542
APP = collection.CACHE/'141-22106-021.dmg'
ARTIFACTS = ROOT/'build/reference-check'/collection.CACHE.name
# Erase BuildManifest and central directory. AEA members are metadata only.
PIN = {
    'OS': ('OS', '141-22233-021.dmg.aea', 11408506880, 11408506880, 0,
           '1a322f67ef7f1e0ef62a99230b9f7e8836b07962bd90bb73c4600b8e7c490569cdc09817c056249586dec151296c78ef'),
    'SystemOS': ('Cryptex1,SystemOS', '141-22145-021.dmg.aea', 2483027968, 2483027968, 0,
                 '3c2f23be814fcac03898b401970a02410473a5e1e16cdefe0bc99fe62a709fb04a9eeda20d2f9719d712afbea3edc2f0'),
    'App': ('Cryptex1,AppOS', '141-22106-021.dmg', 54525952, 33111538, 8,
            '2d165ef8f6180c18318833b8a12d104ab177fd75ff4dadf96a5032a59dc834e30a214eb225e75355c45a7640bc9fb91e'),
}


def check_members(src):
    """Require this Erase identity and unique ZIP records before reading any large member."""
    require(src.stream.size == TOTAL_IPSW and src.cache == collection.CACHE, 'IPSW size or cache mismatch')
    for name, (key, member, size, compressed, kind, digest) in PIN.items():
        entries = [entry for entry in src.zip.infolist() if entry.filename == member]
        require(src.info(key) == (member, size, compressed) and len(entries) == 1 and
                entries[0].compress_type == kind and src.identity['Manifest'][key]['Digest'].hex() == digest,
                name+': BuildManifest or ZIP mismatch')


def metadata(profile, fetch):
    require([(w['name'], w['component']) for w in profile['userdata']['windows']] ==
            [(name, v[0]) for name, v in PIN.items()] and profile['ipsw']['build'] == collection.CACHE.name,
            'unexpected window selection')
    if fetch:
        from unixnu.ipsw import Ipsw
        src = Ipsw(SimpleNamespace(board=profile, out_root=ROOT/'build'), profile['ipsw']['url'])
        try:
            check_members(src)
            if not APP.exists():
                require(shutil.disk_usage(ROOT).free > 11*2**30 and all(not p.is_symlink() and not p.exists()
                        for p in (APP, APP.with_suffix('.dmg.partial'), APP.with_suffix('.dmg.json'))), 'App cache preflight')
                src.jobs = 3
                require(src.extract('Cryptex1,AppOS') == APP, 'unexpected extraction target')
        finally:
            src.zip.close()
            src.stream.close()
    return {name: {'component': key, 'name': member, 'bytes': size, 'zip_bytes': compressed,
                   'method': kind, 'manifest_sha384': digest}
            for name, (key, member, size, compressed, kind, digest) in PIN.items()}


def layout(headers):
    """Dry-run only: signed dimensions for the three windows and external tables, not proof of their presence."""
    require(tuple(headers) == runtime.WINDOWS, 'three ordered signed headers required')
    rows, cursor = [], MIB
    for obj in (False, True):
        for name, header in headers.items():
            require(len(header) == 544 and header[:8] == b'VROOT01\0', 'reference header')
            size, count = struct.unpack_from('<QQ', header, 24)
            require(size and size == count*PAGE and not count % 128, 'pinned image/table alignment')
            size, label, digest = (count*32, name+'.vroot', header[88:120]) if obj else (size, name, header[56:88])
            rows.append({'name': label, 'offset': cursor, 'bytes': size, 'block': 4096 if obj else 512,
                         'flags': 3 if obj else 1, 'sha256': digest.hex()})
            cursor += (size+MIB-1)//MIB*MIB
    return rows, cursor


def manifest(rows, length):
    require(0 < len(rows) <= 8 and length % MIB == 0, 'test manifest geometry')
    block = bytearray(PAGE)
    struct.pack_into('<8sIIQ', block, 0, b'SHNGROOT', 2, len(rows), length)
    for i, row in enumerate(rows):
        struct.pack_into('<32sQQII32s40x', block, 24+128*i, row['name'].encode('ascii'), row['offset'], row['bytes'],
                         row['block'], row['flags'], bytes.fromhex(row['sha256']))
    return seal(block)


def seal(block):
    require(len(block) == PAGE, 'manifest block')
    return bytes(block[:4064])+hashlib.sha256(block[:4064]).digest()


def parser_inputs(page):
    """Magic, count, hash, bounds, duplicate name, overlap, flags, then the planned header."""
    def change(at, value, reseal=True):
        raw = bytearray(page)
        raw[at:at+len(value)] = value
        return seal(raw) if reseal else bytes(raw)
    return [change(0, b'!'), change(12, struct.pack('<I', 9)), change(24, b'!', False),
            change(56, bytes(8)), change(152, page[24:56]), change(184, page[56:64]),
            change(76, struct.pack('<I', 7)), page]


def checkpoints(records, blocks):
    """Only the base NXSB and its bounded descriptor area describe this pinned raw container."""
    root = records[0]
    count, _, start = struct.unpack_from('<IIQ', root, 104)
    require(0 < count <= 64 and 0 < start <= blocks-count, 'App descriptor bounds')
    selected = {i for i in records if not i or start <= i < start+count}
    require(selected == {0, 11882, 11884, 11886, 11888} and records.keys()-selected == {4}, 'App descriptor set')
    for i in selected:
        block = records[i]
        require(struct.unpack_from('<IQ', block, 36) == (PAGE, blocks) and block[104:120] == root[104:120],
                'App active geometry')
    xids = [struct.unpack_from('<Q', records[i], 16)[0] for i in sorted(selected)]
    require(xids == [18, 15, 16, 17, 18], 'App descriptor sequence')
    old = records[4]
    require(struct.unpack_from('<Q', old, 16)[0] == 10 and struct.unpack_from('<IQ', old, 36) == (PAGE, 30606),
            'unexpected historical geometry')


def app_table(image, header, profile):
    require(len(image) == PIN['App'][2] and hashlib.sha384(image).hexdigest() == PIN['App'][5] and
            hashlib.sha256(image).hexdigest() == profile['root']['app_image_sha256'] == header[56:88].hex(),
            'App archive member digest or raw profile mismatch')
    require(image[32:36] == b'NXSB' and image[-512:-508] != b'koly' and len(image) == struct.unpack_from('<Q', header, 24)[0],
            'expected the original raw APFS App image')
    identity = uuid.UUID(profile['root']['app_volume_uuid']).bytes
    volume_count = 0
    records = {}
    table = bytearray()
    for pos in range(0, len(image), PAGE):
        block = image[pos:pos+PAGE]
        tag = block[32:36]
        if tag in (b'NXSB', b'APSB'):
            require(block[:8] == apfs.checksum(block), 'App superblock checksum')
            if tag == b'NXSB':
                records[pos//PAGE] = block
            else:
                require(block[240:256] == header[40:56] == identity, 'App volume UUID')
                volume_count += 1
        table.extend(hashlib.sha256(block).digest())
    checkpoints(records, len(image)//PAGE)
    containers = {b[72:88] for b in records.values()}
    require(volume_count == 7 and len(containers) == 1 and identity not in containers and bytes(16) not in containers and
            len(table) == 425984 and hashlib.sha256(table).digest() == header[88:120], 'App table or UUID drift')
    return bytes(table)


def test_cache(tmp, out, materials):
    kit = check('ShengUfs')
    vr = check('VerifiedRoot')
    adapted = out/'storage-runtime/build/sp11-nvme-storage-sources'
    transforms = storage.transforms()['after_sha256']
    for name in ('NativeUfs.cpp', 'RootLayout.h'):
        require(sha(adapted/name) == transforms['ShengUfs/'+name], 'SP11 derived source mismatch')
    shared = ('VerifiedTableCache.h', 'RootWindowRead.h', 'RootTransportLayout.h')
    require(all(sha(adapted/n) == sha(kit/n) for n in shared), 'cache or window source mismatch')
    body = (adapted/'NativeUfs.cpp').read_text()
    start = storage.unique(body, 'static bool policyTableLba (')
    end = body.index('// Time spent hashing/verifying', start)
    objects_at = storage.unique(body, 'static RootWindow gRootObject[4];')
    hasher = storage.unique(body, 'static bool hashPolicyTable (')
    fragment = body[objects_at:body.index('#if', objects_at)]+body[start:end]+body[hasher:body.index('\n}', hasher)+2]+'\n'
    require('static bool readPolicyTable (' in fragment and fragment.count('hostRead4k (') == 2, 'table readers')
    (tmp/'policy_table.inc').write_text(fragment)
    prefix = tmp/'openssl'
    common = ['-O1', '-g', '-UNDEBUG', '-fno-omit-frame-pointer', '-fsanitize=address,undefined', '-fno-sanitize-recover=all',
              '-I', vr/'include', '-I', prefix/'include', '-I', adapted, '-I', tmp, '-Wno-deprecated-declarations']
    env = dict(os.environ, ASAN_OPTIONS='halt_on_error=1', UBSAN_OPTIONS='halt_on_error=1', LC_ALL='C')
    objects = []
    for source in (vr/'src/verified_root.c', vr/'tests/openssl_provider.c'):
        obj = tmp/(source.stem+'.o')
        subprocess.run(['xcrun', '--sdk', 'macosx', 'clang', '-std=c11', *common, '-c', source, '-o', obj],
                       check=True, cwd=tmp, env=env, timeout=45)
        objects.append(obj)
    for source in (kit/'tests/VerifiedTableCache.cpp', ROOT/'tests/window_cache.cpp'):
        binary = tmp/source.stem
        subprocess.run(['xcrun', '--sdk', 'macosx', 'clang++', '-std=c++17', '-pthread', *common, source, *objects,
                        prefix/'lib/libcrypto.3.dylib', '-o', binary], cwd=tmp, env=env, check=True, timeout=70)
        output = subprocess.run([binary], input=materials if source.stem == 'window_cache' else b'', stdout=subprocess.PIPE,
                                cwd=tmp, env=env, check=True, timeout=90).stdout.decode()
        print(output.strip())
        if source.stem == 'window_cache':
            require(output == 'PASS: layout 3+3, 7 refusals; App 13312 blocks twice, 104 fills, 102 evictions, 2 refused fills\n',
                    'App verifier')
        else:
            match = re.fullmatch(r'concurrent: hits=(\d+) misses=(\d+) reads=(\d+) evictions=(\d+) waits=(\d+)\n'
                                 r'PASS: verified table cache\n', output)
            require(match and int(match[1])+int(match[2]) == 1600 and match[2] == match[3] and int(match[5]) > 0,
                    'upstream cache contention')
    return {'parser': sha(adapted/'RootLayout.h'), 'shared': {n: sha(kit/n) for n in shared},
            'reader': sha(tmp/'policy_table.inc'), 'host_test': sha(ROOT/'tests/window_cache.cpp'),
            'upstream_test': sha(kit/'tests/VerifiedTableCache.cpp'), 'sanitizers': ['address', 'undefined'],
            'negative_layout_cases': 7, 'concurrent_lookups': 1600, 'table_fetches_per_pass': 4, 'cache_slots': 2,
            'fills': 104, 'hits': 13208, 'evictions': 102, 'bad_page_refusals': 2, 'window_read_chunks': 416}


def verify_original(tmp, library, name, image, header, table, profile):
    """Use the original C verifier for every page, and compare its full result to the pinned reference."""
    from unixnu import root_policies
    require(name in runtime.WINDOWS and image.is_file() and not image.is_symlink(), 'expected original image')
    folder = tmp/name
    folder.mkdir()
    key = runtime.POLICIES/name/'trusted-key.bin'
    for filename, value in [('hashes.bin', table), ('manifest.bin', header+table),
                            ('manifest.header.bin', header), ('trusted-key.bin', key.read_bytes())]:
        (folder/filename).write_bytes(value)
    identity = profile['root'][name.lower()+'_volume_uuid']
    digest = profile['root'][name.lower()+'_image_sha256']
    subprocess.run([sys.executable, '-B', check('VerifiedRoot')/'tools/verify_image.py', '--image', image, '--library',
                    tmp/'host/verified-root.dylib', '--trusted-key', key, '--manifest', folder/'manifest.bin',
                    '--volume-uuid', identity, '--minimum-generation', '1', '--output', folder/'verification.json'],
                   check=True, timeout={'App': 90, 'SystemOS': 240, 'OS': 900}[name])
    root_policies.validate(folder, digest, identity, library, full=True)
    require(json.loads((folder/'verification.json').read_text()) ==
            json.loads((runtime.POLICIES/name/'verification.json').read_text()), name+' verified result changed')
    return folder


def verify(tmp, out, profile):
    library, tests = runtime.host_provider(tmp)
    signed, anchor = runtime.reference_headers(library)
    headers = {n: (runtime.POLICIES/n/'manifest.header.bin').read_bytes() for n in runtime.WINDOWS}
    rows, length = layout(headers)
    page = manifest(rows, length)
    require(APP.is_file() and not APP.is_symlink() and APP.stat().st_size == PIN['App'][2], 'use --fetch-app')
    image = APP.read_bytes()
    table = app_table(image, headers['App'], profile)
    folder = verify_original(tmp, library, 'App', APP, headers['App'], table, profile)
    key = folder/'trusted-key.bin'
    blob = struct.pack('<Q', length)+b''.join(parser_inputs(page))+key.read_bytes()+headers['App']+table+image
    cache = test_cache(tmp, out, blob)
    reference = {'App.vroot': table, 'App.manifest': headers['App']+table}
    for name in runtime.WINDOWS:
        require(signed[name]['table_bytes_required'] == rows[3+runtime.WINDOWS.index(name)]['bytes'], 'table size')
    total_tables = sum(item['bytes'] for item in rows[3:])
    bundle_bytes = 32+len(headers)*(16+544)
    require(bundle_bytes == 1712 and bundle_bytes+total_tables > 128*MIB and sha(APP) == rows[2]['sha256'], 'bundle limit')
    report = {
        'verified_root_host': tests, 'signed_headers': {n: signed[n]['signed_header_sha256'] for n in runtime.WINDOWS},
        'reference_anchor_sha256': anchor, 'cache_test': cache, 'local_windows_verified': ['App'], 'missing': ['OS', 'SystemOS'],
        'dry_run': {'rows': rows, 'bytes': length, 'manifest_sha256': hashlib.sha256(page).hexdigest(),
                    'external_tables_bytes': total_tables, 'inline_bundle_bytes': bundle_bytes+total_tables,
                    'handoff_limit': 128*MIB, 'external_bundle_bytes': bundle_bytes},
        'app': {'bytes': len(image), 'blocks': 13312, 'nxsb_primary_and_ring': 5, 'nxsb_historical': 1, 'apsb': 7,
                'sha256': sha(APP), 'table_bytes': len(table), 'full_policy_sha256': sha(folder/'manifest.bin'),
                'envelope_sha384': hashlib.sha384(headers['App']+table).hexdigest(), 'table_sha256': sha(folder/'hashes.bin')},
        'scope': 'Reference policy audit only. No system extraction, install authority, mounted App, root disk or user execution.'}
    return report, reference


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('workspace', type=Path)
    parser.add_argument('--fetch-app', action='store_true', help='check the signed metadata pins; fetch only the App member if absent')
    parser.add_argument('--record', action='store_true')
    args = parser.parse_args()
    require(not args.record or args.fetch_app, 'record requires fresh Apple IPSW metadata verification')
    for name in ('core', 'sheng', 'sp11', 'ShengUfs', 'ufs02', 'ufs86', 'VerifiedRoot'):
        check(name)
    sys.path.insert(0, str(CORE/'scripts'))
    profile = toml(collection.PROFILE)
    inputs = metadata(profile, args.fetch_app)
    with tempfile.TemporaryDirectory(prefix='denali-volumes-') as work:
        report, artifacts = verify(Path(work).resolve(), args.workspace.resolve(strict=True)/'out', profile)
    report.update(ipsw_bytes=TOTAL_IPSW, members=inputs)
    content = json.dumps(report, indent=2, sort_keys=True)+'\n'
    evidence = ROOT/'evidence/volumes.json'
    if args.fetch_app:
        ARTIFACTS.mkdir(parents=True, exist_ok=True)
        for name, value in artifacts.items():
            path = ARTIFACTS/name
            if not path.exists():
                with path.open('xb') as dst:
                    dst.write(value)
    for name, value in artifacts.items():
        path = ARTIFACTS/name
        require(not path.is_symlink() and path.is_file() and path.read_bytes() == value, 'reference artifact: '+name)
    if args.record:
        evidence.write_text(content)
    require(evidence.read_text() == content, 'volume evidence drift')
    print('PASS: App only; planned SHNGROOT bytes', report['dry_run']['bytes'], 'OS and SystemOS not evaluated here')


if __name__ == '__main__':
    main()
