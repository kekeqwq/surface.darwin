"""Fixed three-volume restore fixture for a single read-only TCG root audit. No caller-selected media or keys."""
import ctypes
import hashlib
import json
import os
import stat
import struct
import subprocess
import sys
import uuid
from contextlib import ExitStack, contextmanager

import collection
import cryptex
import os_spool
import os_volume
import restore_member as archive
import runtime
import system_fixture
import volumes
from r0 import require, sha, toml
from sources import ROOT
from volumes import MIB, PAGE

PROFILE = 'virt-triad'
CASES = ('match', 'bad-table')
SERIAL = 'C2TriadOnly'
BASE = 4096
FIRST = BASE*8
SPAN = 16788*MIB
SECTORS = 34447360
FILE = 'mock.vmdk'
IMAGES = (os_spool.RAW, cryptex.RAW, volumes.APP)
LABELS = ('OS', 'SystemOS', 'App')
NAMES = ('os.bin', 'system.bin', 'app.bin')
SIZES = (13822*MIB, 2782*MIB, 52*MIB)
PAGES = tuple(n//PAGE for n in SIZES)
TABLES = tuple(n//128 for n in PAGES)
STARTS = (256, 3538688, 4250880, 4264192, 4291840, 4297472)  # relative 4 KiB pages
LEAD = 17*MIB
TAIL = SECTORS*512-LEAD-sum(SIZES)
LAYOUT = 'd93a00b589d64b7e0757aa40288aaa927a5364382ec5a0dd08faa3629d9a7d8b'
DIGESTS = {'match': 'ab19eb12e2f556ad67238976e1053f936e580c56920f6e4da04802e44b9db63a',
           'bad-table': 'ee3ad93054073b90592f8955a307103677410ca5530a0bcbd7af5801e18cf397'}
SLICES = (('lead.bin', LEAD, 0), *((name, min(size-i, 1792*MIB), i) for name, size in zip(NAMES, SIZES, strict=True)
           for i in range(0, size, 1792*MIB)), ('tail.bin', TAIL, 0))


def geometry():
    sys.path.insert(0, str(ROOT/'tests'))
    from test_disk import Geometry, Part, guid, snapshot
    disk = Geometry('fake:triad', 1, 512, SECTORS, guid(1400))
    return snapshot(disk, (Part(1, guid(1401), guid(1402), FIRST, FIRST+SPAN//512-1, 'C2Triad'),))


def descriptor():
    return system_fixture.flat_descriptor(SLICES)


def references():
    os_report = json.loads(os_volume.EVIDENCE.read_text())
    aux = json.loads(cryptex.EVIDENCE.read_text())
    require(all(r['host_only'] and not r['boot_root_authenticated'] and r['build'] == collection.CACHE.name
                for r in (os_report, aux)) and os_report['reference_anchor_sha256'] == aux['reference_anchor_sha256'] and
            not os_report['apfs']['volume_sealed_flag'] and os_report['apfs']['volume_role'] == 1 and
            not os_report['userspace'] and os_report['export_sha256'] == sha(os_spool.REPORT), 'wrong OS host evidence')
    require(set(aux['images']) == {'App', 'SystemOS'}, 'auxiliary evidence must not supply OS')
    records = {'OS': os_report['image'], **aux['images']}
    root = toml(collection.PROFILE)['root']
    headers = {}
    for i, label in enumerate(LABELS):
        record = records[label]
        header = (runtime.POLICIES/label/'manifest.header.bin').read_bytes()
        identity = uuid.UUID(root[label.lower()+'_volume_uuid'])
        require(hashlib.sha256(header).hexdigest() == record['signed_header_sha256'] and
                header[40:56] == identity.bytes and record['generation'] == 1 and
                header[56:88].hex() == record['image_sha256'] == root[label.lower()+'_image_sha256'] and
                record['image_bytes'] == SIZES[i] and record['blocks_verified_c'] == PAGES[i] and
                record['table_bytes'] == TABLES[i]*PAGE and record['table_sha256'] == header[88:120].hex() and
                record['image_and_erase_sha384'] == volumes.PIN[label][-1], 'triad evidence: '+label)
        headers[label] = header
    rows, size = volumes.layout(headers)
    page = volumes.manifest(rows, size)
    require(tuple(w['offset'] for w in rows) == tuple(n*PAGE for n in STARTS) and size == SPAN and
            tuple(w['bytes'] for w in rows) == (*SIZES, *(n*PAGE for n in TABLES)) and
            hashlib.sha256(page).hexdigest() == LAYOUT and len({h[40:56] for h in headers.values()}) == 3 and
            sum(n for _, n, _ in SLICES) == SECTORS*512 == SPAN+FIRST*1024, 'fixed SHNGROOT layout')
    return page, headers, records


def policies(out, headers):
    bundle = (out/'storage-runtime/build/sheng-source-storage/root-policies.bin').read_bytes()
    tag = struct.pack('<8s9Q', b'VROOTB01', 1, 3, 1712, 80, 544, 624, 544, 1168, 544)
    require(bundle == tag+b''.join(headers[label] for label in LABELS) and hashlib.sha256(bundle).hexdigest() ==
            json.loads((ROOT/'evidence/storage-runtime.json').read_text())['archive']['header_bundle_sha256'],
            'unmodified three-policy handoff required')
    return bundle


def table_chunks(case, headers, records):
    """Check both stored policy files in bounded memory. Mutate only a copy of the final App table byte."""
    require(case in CASES, 'triad control')
    for i, label in enumerate(LABELS):
        modes = cryptex.APP_MODES if label == 'App' else (0o400,)
        total = TABLES[i]*PAGE
        head = headers[label]
        t, a, b = hashlib.sha256(), hashlib.sha256(head), hashlib.sha384(head)
        with (archive.checked_file(volumes.ARTIFACTS/(label+'.vroot'), total, modes) as table,
              archive.checked_file(volumes.ARTIFACTS/(label+'.manifest'), total+544, modes) as manifest):
            require(manifest.read(544) == head, 'policy header drift')
            for offset in range(0, total, archive.CHUNK):
                n = min(archive.CHUNK, total-offset)
                data = table.read(n)
                require(len(data) == n and data == manifest.read(n), 'policy table drift')
                for digest in (t, a, b):
                    digest.update(data)
                if case == 'bad-table' and label == 'App' and offset+n == total:
                    data = data[:-1]+bytes([data[-1] ^ 1])
                yield (STARTS[3+i]-STARTS[3])*PAGE+offset, data
            require(not manifest.read(1) and not table.read(1) and t.digest() == head[88:120] and
                    a.hexdigest() == records[label]['envelope_sha256'] and b.hexdigest() == records[label]['envelope_sha384'],
                    'wrong table or signed envelope')


def tail(case, headers, records, backup):
    end = 0
    for start, data in table_chunks(case, headers, records):
        require(0 <= start-end < MIB and start+len(data) <= TAIL-16*MIB, 'unexpected table or padding')
        yield bytes(start-end)
        yield data
        end = start+len(data)
    require(16*MIB <= TAIL-end < 17*MIB and 0 < len(backup) < MIB, 'backup GPT location')
    yield bytes(TAIL-end-len(backup))
    yield backup


def lead(page, primary):
    require(len(primary) < MIB and len(page) == PAGE, 'triad GPT or manifest')
    return ((bytes(512)+primary).ljust(FIRST*512, b'\0')+page).ljust(LEAD, b'\0')


def private(tmp):
    info = tmp.lstat()
    require(os.getuid() != 0 and tmp.parent == volumes.ARTIFACTS and tmp.resolve(strict=True) == tmp and
            tmp.name.startswith('tcg-triad-') and
            stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700 and
            not os.path.lexists(tmp/'mock.raw'), 'private triad directory required')


def stage(tmp, out, case):
    private(tmp)
    archive.room(tmp, 640*MIB)
    require(case in CASES and not any(p.name in {FILE, 'lead.bin', 'tail.bin', *NAMES, 'synthetic'} for p in tmp.iterdir()),
            'unexpected case or existing backing files')
    page, headers, records = references()
    bundle = policies(out, headers)
    clone = ctypes.CDLL(None, use_errno=True).clonefile
    clone.argtypes, clone.restype = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int], ctypes.c_int
    for path, label, name, size in zip(IMAGES, LABELS, NAMES, SIZES, strict=True):
        dest = tmp/name
        with archive.checked_file(path, size, cryptex.APP_MODES if label == 'App' else (0o400,)) as source:
            require(clone(os.fsencode(path), os.fsencode(dest), 8) == 0, 'private APFS clone required')
            with archive.checked_file(dest, size, cryptex.APP_MODES) as copy:
                cloned = os.fstat(copy.fileno())
                require(not os.path.samestat(os.fstat(source.fileno()), cloned), 'aliased triad source')
            with os.fdopen(os.open(dest, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as target:
                st = os.fstat(target.fileno())
                require(st.st_nlink == 1 and st.st_size == size and stat.S_ISREG(st.st_mode) and
                        os.path.samestat(st, dest.lstat()) and os.path.samestat(st, cloned),
                        'unexpected triad clone identity')
                os.fchmod(target.fileno(), 0o400)
    gpt = geometry()
    for name, parts in (('lead.bin', (lead(page, gpt.primary),)), ('tail.bin', tail(case, headers, records, gpt.backup)),
                        (FILE, (descriptor(),))):
        with (tmp/name).open('xb') as file:
            for block in parts:
                require(file.write(block) == len(block), 'short triad backing file')
            file.flush()
            os.fchmod(file.fileno(), 0o400)
    return str(uuid.UUID(bytes=headers['OS'][40:56])).upper(), bundle


def check_edges(tmp, readers):
    """QEMU's VMDK info omits flat offsets. Read both ends of every extent through QEMU, including offsets over 4 GiB."""
    cmd = ['qemu-io', '-r', '-f', 'vmdk']
    expected = []
    base = 0
    for name, length, start in SLICES:
        for offset in (0, length-PAGE):
            pos = base+offset
            cmd.extend(['-c', f'read -v {pos} {PAGE}'])
            data = os.pread(readers[name].fileno(), PAGE, start+offset)
            require(len(data) == PAGE, 'short extent boundary')
            expected.extend((pos+i, data[i:i+16]) for i in range(0, PAGE, 16))
        base += length
    lines = subprocess.check_output([*cmd, FILE], cwd=tmp, timeout=30, stdin=subprocess.DEVNULL).splitlines()
    rows = [line.split(b':  ', 1) for line in lines if b':  ' in line]
    actual = [(int(pos, 16), bytes.fromhex(data[:47].decode('ascii'))) for pos, data in rows]
    require(actual == expected and base == SECTORS*512, 'QEMU FLAT offset or extent boundary mismatch')


@contextmanager
def disk(tmp, case):
    """Hold all six immutable inodes open. Never expose a verified source inode or a device to QEMU."""
    private(tmp)
    require(case in CASES, 'bad triad control')
    page, headers, records = references()
    gpt = geometry()
    with ExitStack() as stack:
        readers = {}
        def opened(name, size):
            readers[name] = stack.enter_context(archive.checked_file(tmp/name, size))
            return readers[name]
        desc = descriptor()
        require(opened(FILE, len(desc)).read(len(desc)+1) == desc, 'changed triad descriptor')
        start = lead(page, gpt.primary)
        require(opened('lead.bin', LEAD).read(LEAD+1) == start, 'wrong GPT or SHNGROOT')
        digest = hashlib.sha256(start)
        for name, size, label in zip(NAMES, SIZES, LABELS, strict=True):
            reader = opened(name, size)
            require(not any(os.path.samestat(p.lstat(), os.fstat(reader.fileno())) for p in IMAGES), 'original as guest backing')
            image = hashlib.sha256()
            for i in range(0, size, archive.CHUNK):
                n = min(archive.CHUNK, size-i)
                data = reader.read(n)
                require(len(data) == n, 'short triad clone')
                image.update(data)
                digest.update(data)
            require(not reader.read(1) and image.hexdigest() == records[label]['image_sha256'], 'triad payload: '+label)
        suffix = opened('tail.bin', TAIL)
        for part in tail(case, headers, records, gpt.backup):
            require(suffix.read(len(part)) == part, 'wrong triad table, padding or backup GPT')
            digest.update(part)
        require(not suffix.read(1) and digest.hexdigest() == DIGESTS[case], 'unaccounted triad tail or namespace drift')
        info = json.loads(subprocess.check_output(['qemu-img', 'info', '--output=json', '-f', 'vmdk', FILE], cwd=tmp, timeout=30))
        system_fixture.check_flat(info, SLICES, SECTORS)
        check_edges(tmp, readers)
        yield digest.hexdigest()
        private(tmp)
