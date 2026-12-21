"""Private read-only TCG namespace. Only a fixed SystemOS clone, generated GPT and external table; no bootable OS."""
import ctypes
import hashlib
import json
import os
import stat
import subprocess
import sys
import uuid
from contextlib import ExitStack, contextmanager

import c2
import collection
import cryptex
import restore_member
import runtime
import volume_auth
import volume_seal
import volumes
from r0 import require, sha, toml
from restore_member import checked_file
from sources import ROOT
from volumes import MIB, PAGE

PROFILE = 'virt-system'
CASES = ('verified', 'bad-table')
SIZE, TABLE = 2782*MIB, 5564*PAGE
SPAN = 2805*MIB
FIRST = 32768
BASE = FIRST//8
SECTORS = (SPAN+32*MIB)//512
SERIAL = 'C2SystemOnly'
LEAD, TAIL = 17*MIB, 38*MIB
FILE = 'mock.vmdk'
SLICES = (('lead.bin', LEAD, 0), ('payload.bin', SIZE//2, 0), ('payload.bin', SIZE//2, SIZE//2), ('tail.bin', TAIL, 0))


def geometry():
    sys.path.insert(0, str(ROOT/'tests'))
    from test_disk import Geometry, Part, guid, snapshot
    disk = Geometry('fake:system', 1, 512, SECTORS, guid(1300))
    return snapshot(disk, (Part(1, guid(1301), guid(1302), FIRST, FIRST+SPAN//512-1, 'C2System'),))


def descriptor():
    return flat_descriptor(SLICES)


def flat_descriptor(slices):
    # FLAT is just concatenation. RW is the VMDK extent tag, not the attachment mode:
    # every inode is 0400 and QEMU must additionally use readonly=on for this disk.
    text = ('# Disk DescriptorFile\nversion=1\nCID=00000001\nparentCID=ffffffff\ncreateType="twoGbMaxExtentFlat"\n\n'
            '# Extent description\n')
    for name, length, offset in slices:
        text += f'RW {length//512} FLAT "{name}" {offset//512}\n'
    return (text+'\n# The Disk Data Base\n#DDB\nddb.adapterType = "lsilogic"\n').encode('ascii')


def inputs():
    evidence = json.loads(cryptex.EVIDENCE.read_text())
    require(evidence['host_only'] and not evidence['boot_root_authenticated'] and not evidence['os_image_verified'] and
            evidence['build'] == collection.CACHE.name, 'expected host-only cryptex checks')
    record = evidence['images']['SystemOS']
    header = (runtime.POLICIES/'SystemOS/manifest.header.bin').read_bytes()
    require(sha(runtime.POLICIES/'SystemOS/manifest.header.bin') == record['signed_header_sha256'] and
            record['image_bytes'] == SIZE and record['blocks_verified_c'] == SIZE//PAGE and
            record['table_bytes'] == TABLE == SIZE//128 and record['image_sha256'] == header[56:88].hex() and
            record['table_sha256'] == header[88:120].hex(), 'SystemOS host reference mismatch')
    with checked_file(volumes.ARTIFACTS/'SystemOS.vroot', TABLE) as file:
        table = file.read(TABLE)
    with checked_file(volumes.ARTIFACTS/'SystemOS.manifest', 544+TABLE) as file:
        require(file.read(544+TABLE) == header+table and hashlib.sha256(table).digest() == header[88:120] and
                hashlib.sha384(header+table).hexdigest() == record['envelope_sha384'], 'policy mismatch')
    return header, table, record


def oracle():
    """Use all real catalog hashes for the two files, not a fixed header or a marker in place of file data."""
    header, table, record = inputs()
    profile = toml(collection.PROFILE)
    _, roots = volume_auth.audit(profile, False)
    samples = []
    identity = uuid.UUID(profile['root']['systemos_volume_uuid']).bytes
    with checked_file(cryptex.RAW, SIZE) as file:
        actual, _ = cryptex.page_table(file, SIZE, header, profile['root']['systemos_image_sha256'], identity, volumes.PIN['SystemOS'][-1])
        require(actual == table and volume_seal.inspect_image(file, table, 'SystemOS', identity, roots['SystemOS'],
                file_records=samples) == record['apfs'], 'unverified sample source')
    require([(length, len(hashes)) for length, hashes in samples] == [(753664, 46*33), (1777, 33)], 'sample coverage')
    data = b''.join(hashes for _, hashes in samples)
    require(data[::33] == bytes([4])*46+b'\x01', 'sample group lengths')
    return b''.join(data[i+1:i+33] for i in range(0, len(data), 33))


def layout():
    rows = json.loads((ROOT/'evidence/volumes.json').read_text())['dry_run']['rows']
    image, table = dict(rows[1], offset=MIB), dict(rows[4], offset=MIB+SIZE)
    header = (runtime.POLICIES/'SystemOS/manifest.header.bin').read_bytes()
    require((image['name'], image['bytes'], image['sha256']) == ('SystemOS', SIZE, header[56:88].hex()) and
            (table['name'], table['bytes'], table['sha256']) == ('SystemOS.vroot', TABLE, header[88:120].hex()),
            'auxiliary image bounds')
    return volumes.manifest([image, table], SPAN)


def components(case, page, table):
    require(case in CASES and len(page) == PAGE and len(table) == TABLE, 'SystemOS synthetic inputs')
    disk = geometry()
    if case == 'bad-table':
        table = table[:-1]+bytes([table[-1] ^ 1])
    lead = (bytes(512)+disk.primary).ljust(FIRST*512, b'\0')+page
    return lead.ljust(LEAD, b'\0'), table.ljust(TAIL-len(disk.backup), b'\0')+disk.backup


def private(tmp):
    meta = tmp.lstat()
    require(tmp.parent == volumes.ARTIFACTS and tmp.resolve(strict=True) == tmp and tmp.name.startswith('tcg-system-') and
            stat.S_ISDIR(meta.st_mode) and meta.st_uid == os.getuid() and stat.S_IMODE(meta.st_mode) == 0o700,
            'expected private TCG temporary directory')


def stage(tmp, out, case):
    private(tmp)
    restore_member.room(tmp, 384*MIB)
    header, table, record = inputs()
    lead, tail = components(case, layout(), table)
    with checked_file(cryptex.RAW, SIZE) as source:
        clone = ctypes.CDLL(None, use_errno=True).clonefile
        clone.argtypes, clone.restype = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int], ctypes.c_int
        dest = tmp/'payload.bin'
        # Darwin CLONE_NOFOLLOW_ANY. No copy fallback that would consume another multi-GiB image.
        require(clone(os.fsencode(cryptex.RAW), os.fsencode(dest), 8) == 0 and
                not os.path.samestat(os.fstat(source.fileno()), dest.lstat()), 'APFS private snapshot required')
    for name, data in (('lead.bin', lead), ('tail.bin', tail), (FILE, descriptor())):
        with (tmp/name).open('xb') as file:
            require(file.write(data) == len(data), 'short synthetic extent')
            file.flush()
            os.fchmod(file.fileno(), 0o400)
    root = out/PROFILE/'md0.hfs'
    with checked_file(root, c2.MD_SIZE) as file:
        md = file.read(c2.MD_SIZE)
    require(md[1024:1028] == md[-1024:-1020] == b'H+\0\x04' and
            hashlib.sha256(md).hexdigest() == (root.parent/'md0.sha256').read_text().strip(), 'wrong HFS+ scratch root')
    bundle = (out/'storage-runtime/build/sheng-source-storage/root-policies.bin').read_bytes()
    require(len(bundle) == 1712 and bundle[624:1168] == header and hashlib.sha256(bundle).hexdigest() ==
            json.loads((ROOT/'evidence/storage-runtime.json').read_text())['archive']['header_bundle_sha256'], 'fixed three headers')
    with disk(tmp, case) as digest:
        require(record['image_sha256'] == toml(collection.PROFILE)['root']['systemos_image_sha256'], 'SystemOS image pin')
    return md, bundle, digest


@contextmanager
def disk(tmp, case):
    """Keep all backing inodes pinned. Validate the exact local descriptor before asking QEMU to open it."""
    private(tmp)
    _, table, record = inputs()
    lead, tail = components(case, layout(), table)
    with ExitStack() as stack:
        def opened(name, size):
            return stack.enter_context(checked_file(tmp/name, size))
        for name, data in ((FILE, descriptor()), ('lead.bin', lead), ('tail.bin', tail)):
            require(opened(name, len(data)).read(len(data)) == data, 'changed namespace component')
        payload = opened('payload.bin', SIZE)
        require(not os.path.samestat(cryptex.RAW.lstat(), os.fstat(payload.fileno())), 'source may not back the guest directly')
        disk_hash = hashlib.sha256(lead)
        image_hash = hashlib.sha256()
        while part := payload.read(restore_member.CHUNK):
            disk_hash.update(part)
            image_hash.update(part)
        require(image_hash.hexdigest() == record['image_sha256'], 'guest image differs from verified SystemOS')
        disk_hash.update(tail)
        info = json.loads(subprocess.check_output(['qemu-img', 'info', '--output=json', '-f', 'vmdk', FILE], cwd=tmp, timeout=30))
        check_layout(info)
        yield disk_hash.hexdigest()


def check_layout(info):
    check_flat(info, SLICES, SECTORS)


def check_flat(info, slices, sectors):
    extents = [{'virtual-size': length, 'filename': name, 'format': 'FLAT'} for name, length, _ in slices]
    require(info['virtual-size'] == sectors*512 and info['format'] == 'vmdk' and not info.get('backing-filename') and
            info['format-specific']['data'] == {'cid': 1, 'parent-cid': 0xffffffff, 'create-type': 'twoGbMaxExtentFlat',
                                               'extents': extents}, 'not the fixed, flat read-only namespace')
