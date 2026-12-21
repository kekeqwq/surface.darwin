"""Two small, unsealed scratch APFS containers. Never accepts a host disk/image or signing key."""
import hashlib
import json
import struct
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

import apfs
import runtime
import volumes
from apfs import hash_bytes
from r0 import require, sha
from sources import ROOT, check
from volumes import MIB, PAGE

PROFILE = 'virt-pair'
CASES = ('match', 'bad-policy', 'bad-table', 'foreign', 'bad-media')
# The real policy selector requires unique capacities. These names are roles in the production coordinator,
# not claims about the contents (there are no system files or executables in either container).
SIZES = {'OS': 40*MIB, 'SystemOS': 32*MIB}
FIRST, SECTORS, SPAN = 32768, 262144, 75*MIB
OFFSETS = (MIB, 41*MIB, 73*MIB, 74*MIB)


def geometry():
    sys.path.insert(0, str(ROOT/'tests'))
    from test_disk import Geometry, Part, guid, snapshot
    g = Geometry('fake:pair', 1, 512, SECTORS, guid(1200))
    part = Part(1, guid(1201), guid(1202), FIRST, FIRST+SPAN//512-1, 'C2Pair')
    return snapshot(g, (part,))


def anchor_source(key):
    require(len(key) == 395 and hash_bytes(key) != json.loads((ROOT/'evidence/storage-runtime.json').read_text())[
        'archive']['reference_anchor_sha256'], 'isolated test key required')
    return '#include <stdint.h>\nconst uint8_t verified_root_key[395] = {'+','.join(map(str, key))+'};\n'


def create(dest):
    require(not dest.exists() and not dest.is_symlink(), 'never replace a retained root pair')
    kit = check('VerifiedRoot')
    with tempfile.TemporaryDirectory(dir=dest.parent, prefix='generate-') as w:
        tmp = Path(w)
        runtime.host_provider(tmp)
        keys = tmp/'host/keys'
        built = tmp/'built'
        built.mkdir()
        anchor = None
        for name, size in SIZES.items():
            folder, raw, signed = tmp/name, built/(name+'.apfs'), tmp/(name+'.policy')
            (folder/'dev').mkdir(parents=True)
            (folder/'denali-scratch').write_text('TCG test only: '+name+'\n')
            subprocess.run(['/usr/bin/hdiutil', 'create', '-fs', 'APFS', '-volname', 'TCG'+name, '-srcfolder', folder,
                            '-size', f'{size//MIB}m', '-layout', 'NONE', '-format', 'UDTO', tmp/(name+'.cdr')],
                           cwd=tmp, check=True, timeout=60)
            (tmp/(name+'.cdr')).rename(raw)
            identity = apfs.synthetic_superblocks(raw.read_bytes(), size)['uuid']
            subprocess.run([sys.executable, '-B', kit/'tools/manifest.py', '--image', raw, '--private-key', keys/'owner.pem',
                            '--public-key', keys/'owner-public.pem', '--volume-uuid', identity, '--generation', '1',
                            '--output', signed], check=True, timeout=50, stdout=subprocess.DEVNULL)
            key = (signed/'trusted-key.bin').read_bytes()
            require(anchor is None or anchor == key, 'two signers')
            anchor = key
            (signed/'manifest.bin').rename(built/(name+'.manifest'))
        (built/'anchor.bin').write_bytes(anchor)
        (built/'TestAnchor.c').write_text(anchor_source(anchor))
        (built/'hashes.json').write_text(json.dumps({p.name: sha(p) for p in built.iterdir()}, sort_keys=True)+'\n')
        verify(built, tmp)
        built.rename(dest)


def inputs(dest):
    hashes = json.loads((dest/'hashes.json').read_text())
    require(set(hashes) == {'OS.apfs', 'SystemOS.apfs', 'OS.manifest', 'SystemOS.manifest', 'anchor.bin', 'TestAnchor.c'} and
            {p.name for p in dest.iterdir()} == set(hashes) | {'hashes.json'} and not dest.is_symlink() and
            all(not p.is_symlink() and p.is_file() and p.stat().st_nlink == 1 for p in dest.iterdir()), 'scratch input set')
    key = (dest/'anchor.bin').read_bytes()
    require(hash_bytes(key) == hashes['anchor.bin'] and (dest/'TestAnchor.c').read_text() == anchor_source(key) and
            sha(dest/'TestAnchor.c') == hashes['TestAnchor.c'], 'pair test anchor drift')
    identities, headers, images, tables = {}, [], [], []
    for name, size in SIZES.items():
        vol, policy = name+'.apfs', name+'.manifest'
        require((dest/vol).stat().st_size == size and (dest/policy).stat().st_size == 544+size//128, 'scratch size')
        raw, signed = (dest/vol).read_bytes(), (dest/policy).read_bytes()
        identities[name] = apfs.synthetic_superblocks(raw, size)['uuid']
        header, table = signed[:544], signed[544:]
        require(header[:8] == b'VROOT01\0' and struct.unpack_from('<QQ', header, 24) == (size, size//PAGE) and
                uuid.UUID(identities[name]).bytes == header[40:56] and header[56:88].hex() == hashes[vol] == hash_bytes(raw) and
                header[88:120] == hashlib.sha256(table).digest() and header[120:152].hex() == hashes['anchor.bin'] and
                header[152:160] == struct.pack('<Q', 1) and hash_bytes(signed) == hashes[policy], 'synthetic policy drift: '+name)
        headers.append(header)
        tables.append(table)
        images.append(raw)
    require(len(set(identities.values())) == 2, 'duplicate volume identities')
    return identities, headers, images+tables


def verify(dest, tmp):
    identities, _, _ = inputs(dest)
    kit = check('VerifiedRoot')
    for name, size in SIZES.items():
        report = tmp/(name+'.verified.json')
        subprocess.run([sys.executable, '-B', kit/'tools/verify_image.py', '--image', dest/(name+'.apfs'), '--library',
                        tmp/'host/verified-root.dylib', '--trusted-key', dest/'anchor.bin', '--manifest', dest/(name+'.manifest'),
                        '--volume-uuid', identities[name], '--minimum-generation', '1', '--output', report], check=True, timeout=60)
        result = json.loads(report.read_text())
        require(result['real_c_signature_and_block_verification'] and result['blocks_verified'] == size//PAGE and
                result['image_sha256'] == sha(dest/(name+'.apfs')) and not result['boot_root_authenticated'], 'host verification')
    return {'test_inputs': sha(dest/'hashes.json'), 'verified_blocks': [s//PAGE for s in SIZES.values()]}


def bundle(headers):
    require(len(headers) == 2 and all(len(h) == 544 for h in headers), 'exactly two signed headers')
    return struct.pack('<8s7Q', b'VROOTB01', 1, 2, 1152, 64, 544, 608, 544)+b''.join(headers)


def stage_pair(tmp, out, case):
    require(case in CASES, 'unknown pair variant')
    identities, headers, chunks = inputs(out/PROFILE/'fixtures')
    labels = [*SIZES, 'OS.vroot', 'SystemOS.vroot']
    rows = [{'name': name, 'offset': offset, 'bytes': len(chunk), 'sha256': hash_bytes(chunk),
             'block': PAGE if name.endswith('.vroot') else 512, 'flags': 3 if name.endswith('.vroot') else 1}
            for name, offset, chunk in zip(labels, OFFSETS, chunks, strict=True)]
    page, media, policies = volumes.manifest(rows, SPAN), geometry(), bundle(headers)
    def mutate(blob, pos):
        return blob[:pos]+bytes([blob[pos]^1])+blob[pos+1:]
    if case == 'bad-policy':
        policies = mutate(policies, 608+160)
    elif case == 'bad-table':
        chunks[3] = mutate(chunks[3], len(chunks[3])-1)
    elif case == 'bad-media':
        chunks[1] = mutate(chunks[1], 256)
    image = tmp/'mock.raw'
    with image.open('xb') as f:
        f.truncate(SECTORS*512)
        f.seek(512)
        f.write(media.primary)
        f.seek(FIRST*512)
        f.write(page)
        for offset, chunk in zip(OFFSETS, chunks, strict=True):
            f.seek(FIRST*512+offset)
            f.write(chunk)
        f.seek(SECTORS*512-len(media.backup))
        f.write(media.backup)
    image.chmod(0o400)
    return apfs.FOREIGN if case == 'foreign' else identities['OS'], policies
