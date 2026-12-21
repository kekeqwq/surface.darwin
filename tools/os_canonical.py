"""Check 26C5035r's external msys restore metadata against the read-only OS catalog.

Decode the fixed PBZE / Apple Archive envelope in memory only. Never extract entries, call
mtree on a host path, generate a filesystem seal or infer boot authorization from a match.
"""
import ctypes
import hashlib
import io
import re
import struct

import canonical_db
import os_catalog
import restore_member
import volume_auth
import volume_files
import volumes
from r0 import require
from sources import ROOT

EVIDENCE = ROOT/'evidence/OS-canonical.json'
FRAME = 4 << 20
EXPANDED = 226958534
ARCHIVE_SHA = '8a514f7e58a315c6208a765cefd02c4ce48855b3abac11dde5e644839f176a66'
ENTRIES = (('digest.db', 135528448, 0o600, '789701fffec02abe9b1946349216bfbd6ec5293c7b87ee218e3cf559d037f558'),
           ('mtree.txt', 91429842, 0o644, '2c0db13583602ec39381a8d512cbd4c82d4f35c4481feefa9cf94a00a5f840cd'))
DEFAULTS = b'/set type=file xattrsdigest=none.0'
TYPE = {b'file': 8, b'dir': 4, b'link': 10}
REQUIRED = {b'inode', b'siblingid', b'nxattr'}
OCTAL = re.compile(rb'\\([0-3][0-7]{2})')


def decoder():
    func = ctypes.CDLL('/usr/lib/libcompression.dylib').compression_decode_buffer
    func.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_int]
    func.restype = ctypes.c_size_t
    scratch = ctypes.create_string_buffer(FRAME+1)
    def decompress(data):
        n = func(scratch, len(scratch), data, len(data), None, 0x801)  # COMPRESSION_LZFSE
        return scratch[:n]
    return decompress


def frames(body, decode):
    require(body[:12] == struct.pack('>4sQ', b'pbze', FRAME), 'canonical frame size or magic')
    pos = 12
    for start in range(0, EXPANDED, FRAME):
        require(pos+16 <= len(body), 'short PBZE header')
        logical, length = struct.unpack_from('>QQ', body, pos)
        pos += 16
        require(logical == min(FRAME, EXPANDED-start) and 8 < length < logical and pos+length <= len(body), 'PBZE bounds')
        data = body[pos:pos+length]
        require(data.startswith(b'bvx2') and data.endswith(b'bvx$'), 'canonical LZFSE framing')
        part = decode(data)
        require(len(part) == logical, 'canonical LZFSE length')
        yield part
        pos += length
    require(pos == len(body), 'unexpected PBZE suffix')


def split_archive(raw):
    """Only the directory, digest.db and mtree.txt, with definite DATB lengths, in that order."""
    pos = 0
    found = {}
    view = memoryview(raw)
    for name, length, mode, digest in (('', 0, 0o700, None), *ENTRIES):
        path = name.encode('ascii')
        prefix = (b'TYP1'+(b'F' if name else b'D')+b'PATP'+struct.pack('<H', len(path))+path+
                  b'UID1\0GID1\0MOD2'+struct.pack('<H', mode)+b'FLG1\0CTMT')
        size = 6+len(prefix)+28+(8 if name else 0)
        head = bytes(view[pos:pos+size])
        require(len(head) == size and head.startswith(struct.pack('<4sH', b'AA01', size)+prefix) and
                head[6+len(prefix)+12:6+len(prefix)+16] == b'MTMT', 'unexpected Apple Archive entry or path')
        pos += size
        if name:
            require(head[-8:] == struct.pack('<4sI', b'DATB', length) and pos+length <= len(raw), 'canonical DAT bounds')
            data = view[pos:pos+length]
            require(hashlib.sha256(data).hexdigest() == digest, 'canonical entry changed')
            found[name] = data
            pos += length
    require(pos == len(raw), 'canonical archive trailing bytes')
    return found


def metadata():
    body = volume_auth.local('Canonical')  # pin both the complete DER and Erase component digest first
    raw = bytearray()
    n = 0
    for chunk in frames(body, decoder()):
        raw.extend(chunk)
        n += 1
    require(len(raw) == EXPANDED and hashlib.sha256(raw).hexdigest() == ARCHIVE_SHA, 'wrong decompressed canonical archive')
    return split_archive(raw), {'im4p_sha256': volume_auth.PINS['Canonical'][4], 'pbze_frames': n, 'expanded_bytes': len(raw),
                                'expanded_sha256': ARCHIVE_SHA,
                                'members': {name: {'bytes': size, 'sha256': h} for name, size, _, h in ENTRIES}}


def lines(text):
    """Bounded mtree(5) lines including continuations. Comments (including build-machine data) are never reported."""
    acc = b''
    with io.BytesIO(text) as reader:
        while line := reader.readline(513):
            require(line.endswith(b'\n') and line.isascii() and not {0, 13}.intersection(line) and len(acc)+len(line) <= 512,
                    'malformed mtree line')
            if line.endswith(b'\\\n'):
                require(line.endswith(b' \\\n'), 'unexpected mtree continuation')
                acc += line[:-2]
                continue
            line, acc = (acc+line[:-1]).strip(), b''
            if line and not line.startswith(b'#'):
                yield line
    require(not acc, 'unterminated mtree continuation')


def number(value):
    require(0 < len(value) <= 19 and value.isdigit() and (len(value) == 1 or value[0] != 48), 'mtree integer')
    result = int(value)
    require(result <= os_catalog.MASK, 'mtree integer overflow')
    return result


def entry(line, parent):
    root = parent == 1
    word, *tokens = line.split()
    require(not re.search(rb'\\(?![0-3][0-7]{2})', word) and (word == b'.') == root, 'mtree name or root')
    part = OCTAL.sub(lambda m: bytes([int(m[1], 8)]), word)
    name = 'root' if root else os_catalog.name(part+b'\0')
    fields = {}
    for token in tokens:
        key, eq, value = token.partition(b'=')
        require(eq and value and key not in fields, 'duplicate or incomplete mtree field')
        fields[key] = value
    times = {b'time', b'btime', b'ctime', b'ptime'} if root else {b'atime'} if (parent, name) == (2, '.file') else set()
    require(REQUIRED | times <= fields.keys() <= REQUIRED | times | {b'type', b'xattrsdigest'} and
            all(re.fullmatch(rb'\d{10}\.\d{9}', fields[key]) for key in times), 'unexpected mtree fields')
    kind = TYPE.get(fields.get(b'type', b'file'))
    inode, sibling, count = (number(fields[k]) for k in (b'inode', b'siblingid', b'nxattr'))
    attr = fields.get(b'xattrsdigest', b'none.0')
    prefix, _, suffix = attr.partition(b'.')
    require(inode and kind and count <= 3 and (prefix == b'authapfs' if count else attr == b'none.0'), 'mtree type or xattrs')
    stamps = tuple(int(fields[k].replace(b'.', b'')) for k in (b'btime', b'time', b'ctime')) if root else None
    return name, kind, inode, sibling, count, number(suffix), stamps


def bind(catalog, text):
    """Match every namespace record by parent and component. Ignore only APFS's internal private-dir."""
    rows = lines(text)
    require(next(rows, None) == DEFAULTS and catalog.dirs.get((1, 'private-dir')) == (3, 4), 'mtree defaults or internal root')
    pending = set(catalog.dirs)
    pending.remove((1, 'private-dir'))
    stack = [1]
    siblings, owners = set(), {}
    total = xattrs = symlinks = 0
    differences = []
    for row in rows:
        if row == b'..':
            require(len(stack) > 1, 'mtree parent underflow')
            stack.pop()
            continue
        require(not total or len(stack) > 1, 'second mtree root')
        name, kind, inode, sibling, count, fork, stamps = entry(row, stack[-1])
        path = stack[-1], name
        require(path in pending and catalog.dirs[path] == (inode, kind) and (total or (inode, kind) == (2, 4)),
                'missing, repeated or mismatched mtree entry')
        pending.remove(path)
        if stamps:
            raw = struct.unpack_from('<3Q', catalog.inodes[inode], 16)
            differences = [key for key, a, b in zip(('btime', 'mtime', 'ctime'), stamps, raw, strict=True) if a != b]
        if sibling:
            require(sibling not in siblings and catalog.aliases.get(sibling) == (inode, *path), 'mtree hard link mismatch')
            siblings.add(sibling)
        attrs = catalog.attrs.get(inode, {})
        # APFS stores symlink content as an xattr; the external xattr count excludes that content.
        require(count == len(attrs)-(kind == 10) and (os_catalog.LINK in attrs) == (kind == 10) and
                fork == (struct.unpack_from('<Q', attrs[volume_files.FORK], 4)[0] if volume_files.FORK in attrs else 0),
                'mtree xattr count, link or resource fork mismatch')
        if kind == 4:
            require(len(stack) <= 256, 'mtree depth')
            stack.append(inode)
        if kind == 8 and (fork or inode in catalog.refs):
            stream = fork or inode
            require(owners.setdefault(stream, inode) == inode, 'multiply owned canonical stream')
        xattrs += bool(count)
        symlinks += kind == 10
        total += 1
    require(total and stack == [1] and not pending and siblings == catalog.aliases.keys() and owners.keys() == catalog.runs.keys(),
            'incomplete mtree names, hard links or streams')
    return owners, {'names': total, 'sibling_ids': len(siblings), 'symlinks': symlinks, 'entries_with_xattrs': xattrs,
                    'internal_directory_excluded': 1, 'root_timestamps_differ': differences, 'xattr_values_hashed': False}


def verify(catalog, read):
    restore_member.room(volumes.ARTIFACTS, 512 << 20)
    data, inputs = metadata()
    owners, tree = bind(catalog, data.pop('mtree.txt'))
    print('canonical names:', tree['names'], 'external streams:', len(owners))
    checks = canonical_db.verify(catalog, read, owners, data['digest.db'])
    require(tree['root_timestamps_differ'] == ['btime', 'mtime', 'ctime'] and
            (tree['names'], tree['sibling_ids'], checks['streams'], checks['logical_bytes'], checks['hashes']) ==
            (523781, 41351, 254306, 21871492462, 2038430), 'unexpected canonical coverage')
    return {'archive': inputs, 'namespace': tree, 'file_digests': checks, 'digest_db_pages': canonical_db.PAGES,
            'host_only': True, 'seal_reconstructed': False, 'personalized_seal_verified': False, 'boot_root_authenticated': False,
            'userspace': False, 'scope': 'Original OS versus external msys restore metadata. Names, types, inode/sibling IDs, '
            'xattr counts, fork IDs and every external stream digest. No digest.db records for inline or empty files. '
            'No APFS seal construction, root-hash validation, personalization, installation, mount or execution.'}
