"""Selectively acquire the pinned Apple boot inputs; prelink and verify private C2/ABI filesets."""
import argparse
import hashlib
import hmac
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

from linked import verify_kernel
from r0 import CORE, OS, require, sha, toml
from sources import ROOT, check

PROFILE = CORE / 'profiles/os' / OS / 'profile.toml'
CACHE = ROOT / 'build/ipsw/26C5035r'
# Member bytes match the SHA-384 digests in the Erase identity of the pinned restore image.
MEMBERS = {
    'KernelCache': ('kernelcache.release.mac17j', '66bbe2fa3edfae6fe7b479ce78a7e3935ea29ae2f155e0f4ef45cd5b03594720'),
    'DeviceTree': ('DeviceTree.k114cap.im4p', '7810505c5da4894725aed79b21ba673d651fc9fddaf04aafce58ab6f8cd65797'),
    'StaticTrustCache': ('141-22233-021.dmg.aea.trustcache', '6bc49e0dffade1c61401fd3e087636627f1ae7eca26df9b8890b1cb78ffb2963'),
    'Cryptex1,SystemTrustCache': ('141-22145-021.dmg.aea.trustcache', '613d7972025f35c9b22993032fb4643fc7d9df9253778d6cd0734af9a19dff99'),
    'Cryptex1,AppTrustCache': ('141-22106-021.dmg.trustcache', 'ec5028bf90a6341a267f37356573a007fdbb9b5a2574eb9eae019715b589523c'),
}
REQUIRED = {'com.apple.kernel', 'com.apple.kec.corecrypto', 'com.apple.security.AppleImage4',
            'com.apple.security.Image4', 'com.apple.driver.AppleMobileFileIntegrity', 'com.apple.kext.CoreTrust',
            'com.apple.security.sandbox', 'com.apple.iokit.IOStorageFamily', 'com.apple.filesystems.apfs'}


def inputs(fetch):
    check('core')
    profile = toml(PROFILE)
    spec = profile['kernel']['prelink']
    require(profile['ipsw']['fetch'] == list(MEMBERS) and profile['ipsw']['build'] == CACHE.name, 'IPSW profile')
    kc = CACHE / 'kernelcache.decompressed'
    if fetch:
        sys.path.insert(0, str(CORE / 'scripts'))
        from unixnu.ipsw import Ipsw, kernelcache
        ctx = SimpleNamespace(board=profile, out_root=ROOT / 'build')
        src = Ipsw(ctx, profile['ipsw']['url'])
        try:
            require(src.cache == CACHE and src.stream.size == 27206093542, 'IPSW size')
            src.jobs = 4
            for key, (name, pin) in MEMBERS.items():
                member, size, _ = src.info(key)
                require(Path(member).name == name and 0 < size <= 32 << 20, key)
                path = src.extract(key)
                digest = hashlib.sha384(path.read_bytes()).digest()
                require(digest == src.identity['Manifest'][key]['Digest'] and sha(path) == pin, f'IPSW digest {key}')
                print(key, size, pin)
            require(kernelcache(ctx, src) == kc, 'kernelcache path')
        finally:
            src.zip.close()
            src.stream.close()
    for name, pin in MEMBERS.values():
        require(sha(CACHE / name) == pin, f'{name} missing or changed')
    require(sha(kc) == spec['kernelcache_sha256'], 'kernelcache pin')
    return spec, kc


def bundle(path):
    files = [CACHE / name for key, (name, _) in MEMBERS.items() if key.endswith('TrustCache')]
    subprocess.run([sys.executable, '-B', CORE / 'scripts/bundle-ipsw-trust.py', path, *files],
                   check=True, timeout=30)
    return verify_bundle(path)


def verify_bundle(path):
    sys.path.insert(0, str(CORE / 'scripts'))
    from unixnu.ipsw import im4p_payload
    data = path.read_bytes()
    require(struct.unpack_from('<I', data)[0] == 3, 'trust module count')
    offsets = [*struct.unpack_from('<3I', data, 4), len(data)]
    require(offsets[0] == 16, 'trust header')
    entries = []
    for i, (name, pin) in enumerate(list(MEMBERS.values())[2:]):
        raw = (CACHE / name).read_bytes()
        require(hashlib.sha256(raw).hexdigest() == pin, 'trust input digest')
        original = im4p_payload(raw) if raw.startswith(b'0') else raw
        version, count = struct.unpack_from('<I16xI', original)
        require(data[offsets[i]:offsets[i + 1]] == original and version == 2 and len(original) == 24 + count * 24,
                'trust module differs from IPSW')
        entries.append(count)
    return {'trust_sha256': sha(path), 'trust_entries': entries}


def commands(data, at, kind):
    require(0 <= at <= len(data) - 32, 'truncated Mach-O header')
    magic, cpu, subtype, filetype, count, size = struct.unpack_from('<6I', data, at)
    require((magic, cpu, subtype & 0xffffff, filetype) == (0xfeedfacf, 0x100000c, 2, kind), 'Mach-O header')
    pos, end = at + 32, at + 32 + size
    require(count and end <= len(data), 'header size')
    for _ in range(count):
        require(pos + 8 <= end, 'short load command')
        cmd, length = struct.unpack_from('<II', data, pos)
        require(8 <= length <= end - pos and not length % 8, 'command bounds')
        yield cmd, pos, length
        pos += length
    require(pos == end, 'commands length')


def component_mac(data, at, kind):
    sections = {}
    for cmd, pos, length in commands(data, at, kind):
        if cmd != 0x19:
            continue
        require(length >= 72, 'short component segment')
        segment, va, span, fileoff, nbytes, _, _, count = struct.unpack_from('<16s4Q3I', data, pos + 8)
        require(length == 72 + count * 80, 'component sections')
        for i in range(count):
            name, owner, addr, size, offset = struct.unpack_from('<16s16sQQI', data, pos + 72 + i * 80)
            name = name.rstrip(b'\0')
            if name == b'__fips_hmacs' or (name == b'__text' and owner.rstrip(b'\0') == b'__TEXT_EXEC'):
                require(name not in sections and segment == owner and 0 <= addr - va == offset - fileoff and
                        0 < size <= fileoff + nbytes - offset and nbytes <= span and fileoff + nbytes <= len(data),
                        'POST section')
                sections[name] = data[offset:offset + size]
    require(sections.keys() == {b'__text', b'__fips_hmacs'}, 'missing POST section')
    digest = hmac.digest(b'\0', sections[b'__text'], 'sha256')
    require(hmac.compare_digest(digest, sections[b'__fips_hmacs']), 'collection POST mismatch')
    return digest.hex()


def verify(out, profile, folder, spec):
    native = out / profile / 'mach.development.bcm2837'
    source = verify_kernel(native, profile, denali_cover=spec.get('denali_cover', False))
    image = folder / 'kernel.macho'
    info = json.loads((folder / 'kernel.json').read_text())
    require(info['inputs']['kernelcache_sha256'] == spec['kernelcache_sha256'] and
            info['inputs']['native_sha256'] == source['sha256'] and source['format'] == 'chained' and
            info['candidate_sha256'] == sha(image) and info['candidate_bytes'] == image.stat().st_size and
            info['mapping_complete'] and info['candidate_written'] and not info['allow_missing'] and
            not info['stubbed'] and not info['missing'] and not info['stub_symbol'], 'fileset provenance or references')
    security, address = spec['early_security_init'].split('=')
    require(info['early_security_init'] == {security: address}, 'early security registration')
    data = image.read_bytes()
    entries, pcs, segments = {}, [], {}
    base = int(source['base'], 16)
    for cmd, pos, length in commands(data, 0, 12):
        if cmd == 0x80000035:
            require(length >= 32, 'short fileset entry')
            va, offset, key = struct.unpack_from('<QQI', data, pos + 8)
            require(32 <= key < length and offset + 32 <= len(data) and va == base + offset, 'fileset entry bounds')
            name = data[pos + key:data.index(b'\0', pos + key, pos + length)].decode()
            require(name and name not in entries and offset not in entries.values(), 'duplicated member')
            # Validate actual nested headers, not just names in the prelinker's closure report.
            list(commands(data, offset, 2 if name == 'com.apple.kernel' else 11))
            entries[name] = offset
        if cmd == 5:
            require(length == 288 and struct.unpack_from('<II', data, pos + 8) == (6, 68), 'thread state')
            pcs.append(struct.unpack_from('<Q', data, pos + 272)[0])
        if cmd == 0x19:
            require(length >= 72, 'short collection segment')
            name, va, span, offset, size, _, prot, count = struct.unpack_from('<16s4Q3I', data, pos + 8)
            name = name.rstrip(b'\0')
            require(length == 72 + count * 80 and name not in segments and va == base + offset and
                    0 < size <= span and offset + size <= len(data) and prot & 6 != 6 and
                    all(va + span <= other or other + mem <= va for other, mem, *_ in segments.values()),
                    'collection segment')
            segments[name] = va, span, offset, size, prot
    codeless = {'com.apple.kpi.' + k for k in ('bsd', 'dsep', 'iokit', 'libkern', 'mach', 'private', 'unsupported')}
    codeless.add('com.apple.driver.usb.AppleUSBHostPlatformProperties')
    require(REQUIRED <= entries.keys() and len(entries) == 80 and len(info['closure']) == 87 and
            entries.keys() == (set(info['closure']) - codeless) | {'com.apple.kernel'} and
            all((k[1:] not in info['closure']) if k.startswith('!') else (k in info['closure'])
                for k in spec['roots']), 'providers')
    layout = info['statistics']['segment_layout']['__TEXT_EXEC']
    delta = int(layout['new'], 16) - int(layout['old'], 16)
    text, _, _, size, prot = segments[b'__TEXT_EXEC']
    require(base == segments[b'__TEXT'][0] and pcs == [int(source['entry'], 16) + delta] and
            prot & 4 and text <= pcs[0] < text + size, 'collection entry')
    stats = info['statistics']
    # Count all function bindings, not absolute addresses of data objects.
    expected_branches = {'collection-abi': 177, 'gui-abi': 212 + 10 + 69 + 215 + 177, 'virt-gop': 212 + 10,
                         'virt-hid': 69}
    if spec.get('denali_aes'):
        require(spec.get('denali_gop') and spec.get('denali_cover') and
                {'com.apple.iokit.IOCryptoAcceleratorFamily', 'com.apple.security.AppleImage4'} <= entries.keys(),
                'Denali software AES requires the Recovery drivers and original accelerator family')
    if spec.get('denali_gop'):
        require(profile == 'denali-vm-split-tcg' and 'libDenaliRoot.a' in source['linked_archives'] and
                {'com.apple.iokit.IOMobileGraphicsFamily', 'com.apple.iokit.IOSurface',
                 'com.apple.filesystems.apfs', 'com.apple.iokit.IOStorageFamily'} <= entries.keys(),
                'Denali GOP collection providers')
        expected_branches[profile] = 212
        if spec.get('denali_cover'):
            require({'com.apple.iokit.IOHIDFamily', 'com.apple.driver.AppleHIDKeyboard'} <= entries.keys(),
                    'Denali keyboard providers')
            expected_branches[profile] += 69
        if spec.get('denali_aes'):
            expected_branches[profile] += 10
    else:
        require(not spec.get('denali_cover'), 'Denali cover requires a display build')
    if profile == 'virt-triad':
        require({'com.apple.filesystems.apfs', 'com.apple.iokit.IOStorageFamily', 'com.apple.security.AppleImage4',
                 'com.apple.driver.AppleMobileFileIntegrity'} <= entries.keys() and
                'libDenaliVirtTriad.a' in source['linked_archives'], 'triad providers')
    if profile == 'virt-hid':
        require('com.apple.iokit.IOHIDFamily' in entries and 'com.apple.driver.AppleMultitouchDriver' in entries,
                'HID kexts must be present in the fileset')
    require(stats['native_original_branches_rebound'] == expected_branches.get(profile, 0),
            f"unexpected branch dependencies: {stats['native_original_branches_rebound']}")
    require(component_mac(data, entries['com.apple.kernel'], 2) == stats['corecrypto_hmac_sha256'] and
            component_mac(data, entries['com.apple.kec.corecrypto'], 11) ==
            stats['component_hmacs']['com.apple.kec.corecrypto'], 'component MAC reports')
    return dict(profile=profile, base=hex(base), entry=hex(pcs[0]), text_delta=delta, sha256=sha(image),
                bytes=len(data), native_sha256=source['sha256'], closure=len(info['closure']), members=len(entries),
                required_members=sorted(REQUIRED), missing=0, stubbed=0, branches=stats['native_original_branches_rebound'],
                **verify_bundle(folder / 'kernel.macho.trustcache'))


def prelink_args(tree, kernel, spec, kc):
    tool = tree / spec['tool']
    require(tool.resolve().parent == check('XnuPrelink'), 'prelink kit')
    args = [sys.executable, '-B', tool, '--kernel', kernel, '--prelinked', kc,
            '--slide=0', '--early-security-init', spec['early_security_init']]
    for root in spec['roots']:
        args.extend(['--root', root])
    return args


def build(out, profile, spec, kc):
    tree = out / 'tree'
    dest = out / (profile + '-fileset')
    dest.mkdir(exist_ok=True)
    args = prelink_args(tree, out / profile / 'mach.development.bcm2837', spec, kc)
    with tempfile.TemporaryDirectory(dir=out) as work:
        folder = Path(work)
        with (dest / 'prelink.log').open('w') as log:
            result = subprocess.run([*args, '--output', folder / 'kernel.macho'], cwd=tree, check=False,
                                    env=dict(os.environ, PYTHONDONTWRITEBYTECODE='1'), timeout=420,
                                    stdout=log, stderr=subprocess.STDOUT)
        print((dest / 'prelink.log').read_text()[-1200:])
        if result.returncode and (folder / 'kernel.json').exists():
            (folder / 'kernel.json').replace(dest / 'failed.json')
        result.check_returncode()
        bundle(folder / 'kernel.macho.trustcache')
        report = verify(out, profile, folder, spec)
        (folder / 'verified.json').write_text(json.dumps(report, indent=2) + '\n')
        for item in folder.iterdir():
            item.replace(dest / item.name)
    check('XnuPrelink')
    print('verified', profile, report['members'], 'fileset entries,', report['branches'], 'original branches;',
          report['sha256'], 'runtime not qualified')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('workspace', type=Path)
    parser.add_argument('--fetch', action='store_true', help='use checked HTTP ranges, boot inputs only')
    parser.add_argument('--abi', action='store_true', help='also prelink the non-bootable USB ABI experiment')
    options = parser.parse_args()
    spec, kc = inputs(options.fetch)
    for target in (['c2', 'collection-abi'] if options.abi else ['c2']):
        build(options.workspace.resolve() / 'out', target, spec, kc)
