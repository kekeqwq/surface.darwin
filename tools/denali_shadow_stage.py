"""Assemble the private DenaliShadow layout, using only an inert Mach-O test input.

No media writes, ZIP, filesystem attachment, firmware execution or root-policy payload.
The layout is not the P2 probe, not endorsed for real hardware, and not an installer.
"""
import argparse
import hashlib
import json
import os
import struct
import tempfile
import tomllib
from pathlib import Path

import adt
import denali_single
import efi
import lease
from r0 import require
from sources import ROOT

BASE = Path(os.environ.get('DENALI_EFI_BASE', os.path.expanduser('~/.cache/surface.darwin/work/denali-efi-q4of67g5')))
UNIXNU = BASE/'tree/package/Build/Out/AARCH64-RELEASE/UniXNU.efi'
UNIXNU_SHA = '33ea3f5bb7a8707b00ad229c766c6bcd839633885d535574185a8bfd5c1db2ac'
SHADOW = ROOT/'build/shadow-genfw.EmykKHDX/DenaliShadow.efi'
SHADOW_SHA = '70eff56b4564ac89b8b4af91276414bd45c2101b61c2b253fe50d2a9e7071946'
OUT = ROOT/'build/denali-shadow-staged'
BASE_VA = 0xfffffff007004000
ENTRY_OFFSET = 512
OMIT = ('darwinboot-memory-outside', 'darwinboot-loader-inputs')
CONFIG = b'''version = 1
[boot]
timeout = -1
default = "shadow-return"
[kits]
autoload = false
[[driver]]
path = "Payloads/DenaliShadow.efi"
[[entry]]
id = "shadow-return"
title = "Denali memory projection - returns without XNU"
type = "xnu"
path = "Payloads/inert-shadow.macho"
args = "window-auto=0"
confirm = "Diagnostic only. No EBS or installed system. Confirm once?"
'''


def digest(data):
    return hashlib.sha256(data).hexdigest()


def pinned(path, size, expected):
    require(path.resolve(strict=True) == path and path.is_file() and path.stat().st_size == size, 'not the original diagnostic PE input')
    data = path.read_bytes()
    require(digest(data) == expected, 'changed diagnostic PE or accidental release driver')
    return data


def inert_macho():
    # A syntactically readable Mach-O for the loader's original parser, not a kernel.
    # The advertised entry is the zero word (AArch64 UDF). This path must never be entered.
    header = struct.pack('<8I', 0xfeedfacf, 0x100000c, 0, 2, 2, 360, 0, 0)
    segment = struct.pack('<II16sQQQQIIII', 0x19, 72, b'__TEXT', BASE_VA, 4096, 0, 4096, 5, 5, 0, 0)
    thread = struct.pack('<4I', 5, 288, 6, 68).ljust(272, b'\0')+struct.pack('<QQ', BASE_VA+ENTRY_OFFSET, 0)
    require(len(header+segment+thread) < ENTRY_OFFSET and BASE_VA % (2 << 20) == 0x4000, 'fixture parser placement')
    return (header+segment+thread).ljust(4096, b'\0')


def encode(tree):
    children = {k: [] for k in tree}
    for k in tree:
        if k:
            children[k.rpartition('/')[0]].append(k)

    def node(name):
        props = tree[name]
        data = bytearray(struct.pack('<II', len(props), len(children[name])))
        for key, value in props.items():
            data.extend(struct.pack('<32sI', key.encode('ascii'), len(value)))
            data.extend(value)
            data.extend(bytes((-len(value))%4))
        for child in children[name]:
            data.extend(node(child))
        return data

    return bytes(node(''))


def projection(blob):
    nodes = adt.decode(blob)
    require(encode(nodes) == blob, 'unexpected single-core ADT encoding')
    chosen = nodes['/chosen']
    require(chosen.keys() == denali_single.CHOSEN and chosen['random-seed'] == bytes(256) and
            chosen['darwinboot-memory-excluded'] == bytes(1024) and
            [k for k in nodes if k.startswith('/cpus/')] == ['/cpus/cpu0'] and '/psci' not in nodes and
            nodes['/chosen/memory-map'] == {'name': b'memory-map\0'}, 'unexpected baseline ADT fields')
    require(tuple(chosen[key] for key in OMIT) == (bytes(1024), bytes(64)), 'nonempty property must not be silently dropped')
    for key in OMIT:
        del chosen[key]
    result = encode(nodes)
    require(adt.decode(result) == nodes and len(blob)-len(result) == 1160, 'shadow ADT delta')
    return result


def inputs(tmp):
    report, normalized = denali_single.projection(tmp)
    require(report == json.loads(denali_single.EVIDENCE.read_text()), 'source ADT does not match accepted report')
    config = tomllib.loads(CONFIG.decode())
    require(config['boot'] == {'timeout': -1, 'default': 'shadow-return'} and
            config['kits'] == {'autoload': False} and len(config['driver']) == len(config['entry']) == 1 and
            config['entry'][0]['confirm'], 'diagnostic must require explicit confirmation')
    uni = pinned(UNIXNU, 99328, UNIXNU_SHA)
    shadow = pinned(SHADOW, 33280, SHADOW_SHA)
    efi.inspect(uni, 'locked UniXNU application', 10)
    efi.inspect(shadow, 'return-only DenaliShadow', 11)
    return {'EFI/BOOT/BOOTAA64.EFI': uni, 'EFI/UniXNU/unixnu.toml': CONFIG, 'EFI/UniXNU/Payloads/DenaliShadow.efi': shadow,
            'EFI/UniXNU/Payloads/inert-shadow.macho': inert_macho(),
            'EFI/UniXNU/Payloads/inert-shadow.macho.adt': projection(normalized)}


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--prepare', action='store_true')
    args = parser.parse_args()
    require(os.geteuid() != 0 and OUT.resolve() == OUT and (not args.prepare or not os.path.lexists(OUT)), 'exclusive local staging only')
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix='denali-shadow-inputs-') as d:
        files = inputs(Path(d).resolve())
    tree = OUT/'private-tree'
    if args.prepare:
        OUT.mkdir(mode=0o700)
        for key, data in files.items():
            f = tree/key
            f.parent.mkdir(parents=True, exist_ok=True)
            lease.store(f, data)
    lease.private(OUT)
    require({str(p.relative_to(tree)) for p in tree.rglob('*') if not p.is_dir()} == set(files), 'unexpected staged payload set')
    require(all(p.resolve() == p and not p.is_symlink() for p in tree.rglob('*')), 'linked or misdirected staged payload')
    require(all(lease.checked(tree/key, len(data)) == data for key, data in files.items()), 'staged bytes differ')
    print(json.dumps({'scope': 'private return-only diagnostic layout; no USB, root, kernel execution, EBS or hardware qualification',
                      'files': {name: {'sha256': digest(data), 'bytes': len(data)} for name, data in files.items()}}, sort_keys=True))


if __name__ == '__main__':
    main()
