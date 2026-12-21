"""Inspect fixed boot paths and Data template relationships in the authenticated OS catalog, not the host FS."""
import ctypes
import hashlib
import plistlib
import struct
from collections import Counter

import os_catalog
import volume_files as files
from r0 import require

CORE = '/System/Library/CoreServices/'
SKY = '/System/Library/PrivateFrameworks/SkyLight.framework/'
TEMPLATE = '/System/Library/Templates/Data'
BUNDLES = ('loginwindow', 'Dock', 'Finder')
PROGRAMS = {'launchd': '/sbin/launchd', 'dyld': '/usr/lib/dyld', 'WindowServer': SKY+'Versions/A/Resources/WindowServer',
            **{app: CORE+app+'.app/Contents/MacOS/'+app for app in BUNDLES}}
FIRMLINKS = '/usr/share/firmlinks'
LINKS = {'/etc': 'private/etc', '/tmp': 'private/tmp', '/var': 'private/var',
         '/System/Cryptexes/OS': '../../System/Volumes/Preboot/Cryptexes/OS',
         '/System/Cryptexes/App': '../../System/Volumes/Preboot/Cryptexes/App',
         '/System/Library/Frameworks/JavaScriptCore.framework':
             '../../../System/Cryptexes/OS/System/Library/Frameworks/JavaScriptCore.framework',
         TEMPLATE+'/Applications/Safari.app': '../System/Cryptexes/App/System/Applications/Safari.app',
         SKY+'Resources': 'Versions/Current/Resources', SKY+'Versions/Current': 'A'}


def lzvn_chunk(raw, n, decode):
    """Type 8. Some authenticated chunks include data after EOS, including a second EOS-shaped sequence.

    Use LZFSE's documented bvxn block framing (lzfse/src/lzfse_internal.h) and the system decoder.
    Don't assume that a match in arbitrary literal bytes denotes an instruction. Require exactly one
    self-contained, successful block with the expected output. All stored bytes (even suffixes) are
    independently covered by the signed 4 KiB page table; no bytes of the input file are changed.
    """
    require(0 < n <= files.CHUNK and 8 <= len(raw) <= files.CHUNK+1 and raw[0] != 6, 'LZVN chunk dimensions')
    eos = b'\x06'+bytes(7)
    decoded = None
    start = 0
    for _ in range(16):
        pos = raw.find(eos, start)
        if pos < 0:
            break
        end = pos+len(eos)
        packet = struct.pack('<4sII', b'bvxn', n, end)+raw[:end]+b'bvx$'
        part = decode(packet)
        if part:
            require(decoded is None and len(part) == n, 'ambiguous or wrong length LZVN chunk')
            decoded = part
        start = end
    require(decoded and raw.find(eos, start) < 0, 'missing LZVN end or too many candidates')
    return decoded


def decoder():
    func = ctypes.CDLL('/usr/lib/libcompression.dylib').compression_decode_buffer
    func.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_int]
    func.restype = ctypes.c_size_t
    buf = ctypes.create_string_buffer(files.CHUNK+1)
    def decode(packet):
        size = func(buf, len(buf), packet, len(packet), None, 0x801)  # COMPRESSION_LZFSE
        return buf.raw[:size]
    return lambda raw, n: lzvn_chunk(raw, n, decode)


def firmlinks(catalog, data):
    require(0 < len(data) <= 16384 and data.endswith(b'\n') and b'\0' not in data and b'\r' not in data, 'firmlink file')
    linked, missing, sources = set(), [], set()
    for line in data[:-1].decode('utf-8').split('\n'):
        source, tab, target = line.partition('\t')
        require(tab and source == '/'+target and '\t' not in target and source not in sources and
                len(('/System/Volumes/Data/'+target).encode()) < 1024, 'unexpected firmlink mapping')
        sources.add(source)
        absent = source == '/AppleInternal'
        inode = catalog.lookup(source, 4, absent=absent)
        other = catalog.lookup(TEMPLATE+source, 4, absent=absent)
        if absent:
            missing.append(source)
            continue
        attr = catalog.attrs.get(inode, {}).get(os_catalog.FIRM, b'')
        require(inode != other and inode not in linked and attr[:2] == b'\2\0' and attr[4:] == target.encode()+b'\0',
                'missing or inconsistent OS firmlink xattr')
        linked.add(inode)
    require('/private' in sources and missing == ['/AppleInternal'] and len(linked) == 18 and
            linked == {i for i, attrs in catalog.attrs.items() if os_catalog.FIRM in attrs}, 'incomplete firmlink coverage')
    return {'listed': len(sources), 'matched_source_attribute_and_template': len(linked), 'absent_on_both': missing,
            'private_present': True, 'installed': False}


def paths(catalog):
    for path, target in LINKS.items():
        inode = catalog.lookup(path, 10)
        require(catalog.attrs[inode][os_catalog.LINK][4:] == target.encode()+b'\0', 'wrong symlink target: '+path)
    for path in ('/dev', '/private', '/System/Volumes/Data', '/System/Volumes/Preboot', '/System/Volumes/VM'):
        inode = catalog.lookup(path, 4)
        require(not any(catalog.inodes[inode][56:60]), 'nonempty OS mount point')
    for subdir in ('/private/var/vm', '/private/tmp', '/private/etc', '/Users/Shared', '/Library/User Template',
                   '/private/var/db/dslocal/nodes/Default/users', '/private/var/db/dslocal/nodes/Default/groups'):
        catalog.lookup(TEMPLATE+subdir, 4)
    for path in ('/System/Volumes/Preboot/Cryptexes', '/private/preboot', TEMPLATE+'/private/preboot',
                 '/System/Library/dyld', '/usr/lib/libSystem.B.dylib'):
        catalog.lookup(path, None, absent=True)
    return {'checked_symlinks': len(LINKS), 'data_template': TEMPLATE, 'vm_template': True,
            'private_preboot': False, 'preboot_cryptexes': False, 'shared_cache_directory': False,
            'standalone_libsystem': False, 'empty_mount_points': 5}


class Samples:
    def __init__(self, catalog, read):
        self.catalog, self.read = catalog, read
        self.lzvn = decoder()
        self.totals, self.samples = Counter(), {}

    def file(self, path, *, executable=False):
        # Only fixed callers, never a user-selected path or an executable file on the host.
        inode = self.catalog.lookup(path, 8)
        raw = self.catalog.inodes[inode]
        uid, gid, mode = struct.unpack_from('<IIH', raw, 72)
        require(not uid and not gid and not mode & 0o022 and (not executable or mode == 0o100755),
                'startup item permissions')
        attrs = self.catalog.attrs.get(inode, {})
        kind, stream, stored, allocation, size = files.file_info(raw, attrs, os_volume=True)
        require(kind in ('plain', 'lzvn') and allocation == files.page_size(stored) and
                0 < size <= 32 << 20 and 0 < stored <= 32 << 20, 'unsupported startup item')
        parts = files.chunks(self.read, self.catalog.runs[stream], stored, size, self.lzvn if kind == 'lzvn' else None,
                             self.totals, lzvn=kind == 'lzvn')
        data = b''.join(parts)
        require(len(data) == size and path not in self.samples, 'wrong startup file size or duplicate')
        self.samples[path] = {'bytes': size, 'storage': kind, 'sha256': hashlib.sha256(data).hexdigest()}
        return data

    def inspect(self):
        layout = paths(self.catalog)
        layout['firmlinks'] = firmlinks(self.catalog, self.file(FIRMLINKS))
        version = plistlib.loads(self.file(CORE+'SystemVersion.plist'))
        require((version['ProductName'], version['ProductVersion'], version['ProductBuildVersion']) ==
                ('macOS', '27.3', '26C5035r'), 'system version drift')
        for name, expected in [('loginwindow', PROGRAMS['loginwindow']), ('WindowServer', SKY+'Resources/WindowServer')]:
            label = 'com.apple.'+name
            job = plistlib.loads(self.file('/System/Library/LaunchDaemons/'+label+'.plist'))
            require(job['Label'] == label and job['ProgramArguments'][0] == expected and job.get('Program', expected) == expected,
                    'launch daemon path mismatch')
        layout.update(launch_daemons=['loginwindow', 'WindowServer'], version=version['ProductVersion'])
        return layout
