"""Offline, read-only consistency checks for six original OS arm64e slices. Not CMS or AMFI validation.

Layouts: Mach-O fat.h/loader.h, XNU osfmk/kern/cs_blobs.h and EXTERNAL_HEADERS/TrustCache/RawTypes.h.
No signing, editing or extending the trust cache. No execution. The fixed restore image is the only input.
"""
import hashlib
import plistlib
import struct

import collection
from os_startup import BUNDLES, CORE, PROGRAMS
from r0 import require

ARM = 0x100000c
ARM64E = 0x80000002
PAGE = 1 << 14
TYPES = {0: 0xfade0c02, 2: 0xfade0c01, 5: 0xfade7171, 7: 0xfade7172, 9: 0xfade8181, 65536: 0xfade0b01}


def static_entries(module):
    require(len(module) >= 24, 'short static trust cache')
    version, count = struct.unpack_from('<I16xI', module)
    require(version == 2 and count and len(module) == 24+count*24, 'static trust cache framing')
    entries = {}
    previous = b''
    for cd, typ, _, _, reserved in struct.iter_unpack('<20s4B', module[24:]):
        require(cd > previous and typ in (1, 2) and not reserved, 'static trust cache entry')
        entries[cd] = typ
        previous = cd
    return entries


def trust_cache():
    from unixnu.ipsw import im4p_payload
    name, pin = collection.MEMBERS['StaticTrustCache']
    data = (collection.CACHE/name).read_bytes()
    require(hashlib.sha256(data).hexdigest() == pin, 'wrong static trust cache')
    entries = static_entries(im4p_payload(data) if data.startswith(b'0') else data)
    require(len(entries) == 18568, 'unexpected static trust cache size')
    return entries


def arm64e(data, linker):
    expected = [(ARM, ARM64E), (ARM, 0x8000000c)]
    if linker:
        expected.insert(0, (0x1000007, 3))
    require(len(data) >= 8+20*len(expected) and struct.unpack_from('>II', data) == (0xcafebabe, len(expected)),
            'unexpected universal binary')
    end = 8+20*len(expected)
    selected = None
    for i, arch in enumerate(expected):
        cpu, subtype, offset, size, align = struct.unpack_from('>5I', data, 8+i*20)
        require((cpu, subtype) == arch and align == 14 and end <= offset <= len(data)-size and not offset % PAGE and
                size >= 32 and struct.unpack_from('<4I', data, offset) == (0xfeedfacf, cpu, subtype, 7 if linker else 2),
                'wrong slice header or geometry')
        end = offset+size
        if subtype == ARM64E:
            selected = data[offset:end]
    require(selected and end == len(data), 'missing arm64e slice or trailing file bytes')
    return selected


def components(raw, linker):
    sig = info = name = None
    for cmd, pos, length in collection.commands(raw, 0, 7 if linker else 2):
        if cmd == 0x1d:
            require(length == 16 and sig is None, 'expected one LC_CODE_SIGNATURE')
            sig, size = struct.unpack_from('<II', raw, pos+8)
            require(sig+size == len(raw) and size >= 12, 'signature command bounds')
        elif cmd in (14, 15):
            require(name is None and cmd == (15 if linker else 14) and length >= 12 and
                    struct.unpack_from('<I', raw, pos+8)[0] == 12, 'dyld command')
            name = raw[pos+12:pos+length]
        elif cmd == 25:
            require(length >= 72, 'short segment')
            n = struct.unpack_from('<I', raw, pos+64)[0]
            require(length == 72+80*n, 'segment command length')
            for j in range(n):
                section, owner, _, size, offset = struct.unpack_from('<16s16sQQI', raw, pos+72+80*j)
                if section.rstrip(b'\0') == b'__info_plist':
                    require(info is None and owner.rstrip(b'\0') == b'__TEXT' and 0 < offset <= len(raw)-size and size,
                            'invalid embedded Info.plist')
                    info = raw[offset:offset+size]
    require(sig and name and name.endswith(b'\0') and name.rstrip(b'\0') == b'/usr/lib/dyld', 'missing signature or dyld path')
    return sig, info


def blobs(data):
    require(len(data) >= 12, 'short signature')
    magic, size, count = struct.unpack_from('>3I', data)
    end = 12+8*count
    require(magic == 0xfade0cc0 and 0 < count <= len(TYPES) and end <= size <= len(data), 'SuperBlob header')
    parts = {}
    for i in range(count):
        slot, at = struct.unpack_from('>II', data, 12+8*i)
        require(slot in TYPES and slot not in parts and end == at <= size-8, 'signature blob offset or type')
        typ, length = struct.unpack_from('>II', data, at)
        end = at+length
        require(typ == TYPES[slot] and length >= 8 and end <= size, 'wrong signature blob length or magic')
        parts[slot] = data[at:end]
    # Bytes after SuperBlob.length are outside the indexed blobs; the RAW table still covers them.
    require(end == size and {0, 2, 65536} <= parts.keys(), 'missing CodeDirectory, requirements or CMS container')
    return parts


def check_directory(code, cd, special, trusted):
    require(len(cd) >= 88, 'short CodeDirectory')
    magic, size, version, _, offset, ident, count, pages, limit = struct.unpack_from('>9I', cd)
    require((magic, size, version, ident) == (TYPES[0], len(cd), 0x20400, 88) and cd[36:40] == bytes((32, 2, 27, 14)) and
            not any(cd[40:64]) and limit == len(code) and pages == (limit+PAGE-1)//PAGE and pages and
            offset+pages*32 == size and 0 < count <= 9 and 88 < offset-count*32, 'CodeDirectory layout or coverage')
    require(trusted.get(hashlib.sha256(cd).digest()[:20]) == 2, 'not in original static trust cache as SHA-256')
    identifier = cd[ident:offset-count*32]
    require(identifier.startswith(b'com.apple.') and not identifier[-1] and identifier.count(b'\0') == 1,
            'unexpected CodeDirectory identifier')
    require({1, 2} <= special.keys() <= set(range(1, count+1)), 'missing or extra special slots')
    for slot in range(1, count+1):
        expected = hashlib.sha256(special[slot]).digest() if slot in special else bytes(32)
        require(cd[offset-slot*32:offset-(slot-1)*32] == expected, 'CodeDirectory special slot mismatch')
    for i in range(pages):
        digest = hashlib.sha256(code[i*PAGE:(i+1)*PAGE]).digest()
        require(cd[offset+32*i:offset+32*(i+1)] == digest, 'CodeDirectory page mismatch')
    # An embedded XML terminator is included in the hash above. Only omit it in the XML parser's input.
    info = special[1]
    if info.startswith(b'<?xml'):
        info = info.removesuffix(b'\0')
    require(plistlib.loads(info)['CFBundleIdentifier'].encode()+b'\0' == identifier, 'bundle identifier mismatch')
    return {'arm64e_code_pages': pages, 'special_slots_present': len(special), 'original_static_cache_entry': True}


def inspect(samples):
    cache = trust_cache()
    reports = {}
    for name, path in PROGRAMS.items():
        linker = name == 'dyld'
        raw = arm64e(samples.file(path, executable=True), linker)
        offset, info = components(raw, linker)
        parts = blobs(raw[offset:])
        cd = parts.pop(0)
        parts.pop(65536)  # do not interpret or claim to verify CMS
        if name in BUNDLES:
            require(info is None, 'unexpected embedded Info.plist')
            folder = CORE+name+'.app/Contents/'
            info = samples.file(folder+'Info.plist')
            parts[3] = samples.file(folder+'_CodeSignature/CodeResources')
        require(info, 'missing Info.plist')
        parts[1] = info
        reports[name] = check_directory(raw[:offset], cd, parts, cache)
    return reports
