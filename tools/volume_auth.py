"""Pinned Image4 volume metadata only. Check byte identity and framing, not personalization or boot trust."""
import hashlib
import os
import struct
import tempfile
from pathlib import Path
from types import SimpleNamespace

import restore_member
import volumes
from r0 import require
from sources import ROOT

FOLDER = volumes.ARTIFACTS/'volume-metadata'
# volume -> (component, IM4P tag, bytes, compressed bytes, SHA-256, Erase SHA-384)
PINS = {
    'OS': ('SystemVolume', b'isys', 229, 141, 'a5b7765a61ce908c1b228109865a665e9f4699f8b1636decfd0458f3fd83c786',
           'cfffaf4d1d5c49f5d6a86e48ec6e588dbbd6d7007efc6e5b5c564282c933b0a9990e17dbb1bb534aaad599486fbad76e'),
    'SystemOS': ('Cryptex1,SystemVolume', b'cssy', 229, 68, '678e8f6eb6a8720ffff60eca7c52ded20a09a3733b5d3a32743dd7f8d50b4d09',
                 '03ba7acac66aa3bc7ace885f987dd91c5e7dc8174cffef9b2e654c1e01ff100a273f5257b41d4a22a980ce17e76a0c89'),
    'App': ('Cryptex1,AppVolume', b'casy', 229, 69, '4062a8eab4e71f373a1977c9ed6b04d75a153f895f19b6abd1c6f27cacd1180f',
            'e692f40520c6a4d8d5ecc35b336ac1f4db71b4fa65c1766eb5c1ce428bd40ddf67d6a7110e1a0920aa18ce613acddeab'),
    'Canonical': ('Ap,SystemVolumeCanonicalMetadata', b'msys', 79018205, 78152483,
                  '1b6698c1482d4f02b58623a422b71075db8ed99ff7894bb6b50d78ed5a7d9196',
                  'a16e1fd4ac81bc64fffffa8589905aa3e6f0705f52957c06342a92d9be6f6178e2206693e3ca41a96525ff49f847d3ef'),
}


def member(label):
    name = volumes.PIN['OS' if label == 'Canonical' else label][1]
    return 'Firmware/'+name+('.mtree' if label == 'Canonical' else '.root_hash')


def payload(raw, tag):
    """Only the four known, definite-length DER sequences; reject extra fields or a trailing manifest."""
    id_fields = b'\x16\x04IM4P\x16\x04'+tag+b'\x16\x010'
    if tag == b'msys':
        prefix = b'\x30\x84\x04\xb5\xb8\xd7'+id_fields+b'\x04\x84\x04\xb5\xb8\xc2'
        require(len(raw) == 79018205 and raw.startswith(prefix+b'pbze'), 'msys metadata framing')
    else:
        prefix = b'\x30\x81\xe2'+id_fields+b'\x04\x81\xd0'
        require(tag in (b'isys', b'cssy', b'casy') and len(raw) == 229 and raw.startswith(prefix) and
                struct.unpack_from('<4I', raw, len(prefix)) == (2, 0, 1, 32), 'volume root hash framing')
        require(any(raw[len(prefix)+16:len(prefix)+48]) and (any(raw[len(prefix)+48:]) == (tag == b'isys')),
                'empty root or unexpected trailing fields')
    return raw[len(prefix):]


def checked(label, data):
    _, tag, size, _, pin, manifest = PINS[label]
    require(len(data) == size and hashlib.sha256(data).hexdigest() == pin and hashlib.sha384(data).hexdigest() == manifest,
            'metadata digest mismatch: '+label)
    return payload(data, tag)


def identities(src):
    volumes.check_members(src)
    selected = src.identity
    identities = [i for i in src.manifest['BuildIdentities'] if i['Info']['DeviceClass'] == selected['Info']['DeviceClass']
                  and i['ApChipID'] == selected['ApChipID'] and i['ApBoardID'] == selected['ApBoardID']]
    require(sorted(i['Info']['RestoreBehavior'] for i in identities) == ['Erase', 'Erase', 'Update'], 'restore identities')
    for label, (component, _, size, compressed, _, manifest) in PINS.items():
        path = member(label)
        matches = [e for e in src.zip.infolist() if e.filename == path]
        require(src.info(component) == (path, size, compressed) and len(matches) == 1 and matches[0].compress_type == 8,
                'metadata ZIP identity: '+label)
        for item in identities:
            m = item['Manifest'][component]
            require(m['Digest'].hex() == manifest and m['Info']['Path'] == path and m['Info']['Personalize'] is True,
                    'restore metadata mismatch for '+label)


def fetch(profile):
    from unixnu.ipsw import Ipsw
    FOLDER.mkdir(mode=0o700, exist_ok=True)
    restore_member.room(FOLDER, sum(pin[2] for pin in PINS.values()))
    src = Ipsw(SimpleNamespace(board=profile, out_root=ROOT/'build'), profile['ipsw']['url'])
    try:
        identities(src)
        with tempfile.TemporaryDirectory(dir=FOLDER) as tmp:
            for label, (component, _, size, compressed, _, _) in PINS.items():
                path = FOLDER/Path(member(label)).name
                require(not path.is_symlink(), 'unexpected metadata symlink')
                if path.exists():
                    continue  # audit subsequently verifies every local byte
                entry = src.zip.getinfo(src.member(component))
                with src.zip.open(entry) as reader, src.stream.prefetch(src.stream.tell(), compressed, 3):
                    raw = reader.read(size+1)
                checked(label, raw)
                stage = Path(tmp)/path.name
                with stage.open('xb') as writer:
                    require(writer.write(raw) == size, 'short metadata write')
                    writer.flush()
                    os.fsync(writer.fileno())
                    os.fchmod(writer.fileno(), 0o400)
                os.link(stage, path)
    finally:
        src.zip.close()
        src.stream.close()


def local(label):
    size = PINS[label][2]
    path = FOLDER/Path(member(label)).name
    with restore_member.checked_file(path, size) as reader:
        return checked(label, reader.read(size+1))


def audit(profile, refresh):
    require(FOLDER.resolve() == FOLDER, 'metadata directory symlink')
    if refresh:
        fetch(profile)
    reports, roots = {}, {}
    for label, (component, tag, size, _, pin, manifest) in PINS.items():
        body = local(label)
        reports[label] = {'component': component, 'im4p': tag.decode(), 'bytes': size, 'sha256': pin,
                          'manifest_sha384': manifest, 'payload_bytes': len(body), 'personalize': True,
                          'payload_sha256': hashlib.sha256(body).hexdigest(), 'personalized_im4m_present': False}
        if label != 'Canonical':
            roots[label] = body[16:48]
    require(len(set(roots.values())) == 3, 'aliased volume hashes')
    return reports, roots
