"""Build a read-only IOKit boot disk using the original Apple Recovery GPT and APFS.
No system UUID or GPT bytes are written to the repository.
"""
import os
from pathlib import Path
import struct
import sys
from uuid import UUID

import adt
import denali_26c91_mount as mount
from denali_26c91_mount import loader, recovery as rk, require, sha, one, ROOT, EXTRA
from denali_26c91_recovery_kernel import PROBE, recovery
from denali_26c91_disk_boot import prop

FILES = {
    'gpt-first.bin': (20480, 'ec3b5489b3ba52a295ede308a65a62721161cf86e026c40fcca5ca19f826a062'),
    'gpt-last.bin': (16896, '3c0c1b638269c62c00e5dc443cd1b72b6ffcfb1f5bdcad9645b723684195b2cc'),
    'base-prefix.bin': (64, 'd2e18580696f06991250e6f4f6d9b335bb8b7094146dfac85abe9ecb7c55029b'),
    'ram-root-uuid.bin': (16, 'ceebd5d20155f8692e3bb7e31fd666b1fe2f69335c6f087c1aea271c5b9a08cb'),
}


def private_inputs():
    if any(not (recovery.WORK/k).exists() for k in FILES):
        entries, _, _ = recovery.metadata()
        recovery.prepare(entries)
        with recovery.RAW.open('rb') as f:
            recovery.verify_table(f)
            def read(n):
                require(n in range(recovery.BLOCKS), 'APFS address')
                return os.pread(f.fileno(), 4096, recovery.OFFSET+n*4096)
            nx = recovery.ck.parse_nx(read(0), recovery.BLOCKS)
            oid, = nx.fs_oids
            objects = recovery.seal.omap(read, nx.omap, nx.xid, recovery.BLOCKS)
            volume = recovery.seal.mapped(read, objects, oid, 13)
            require(volume[32:36] == b'APSB' and struct.unpack_from('<H', volume, 964)[0] == 1 and
                    volume[1008:1024] == bytes(16) and not recovery.seal.u64(volume, 216), 'other root layout')
            tail = recovery.OFFSET + recovery.SIZE
            chunks = (os.pread(f.fileno(), recovery.OFFSET, 0),
                      os.pread(f.fileno(), recovery.RAW_SIZE-tail, tail), read(0)[:64], volume[240:256])
            for key, data in zip(FILES, chunks, strict=True):
                path = recovery.WORK/key
                if not path.exists():
                    with path.open('xb') as dest:
                        dest.write(data)
    for name, (length, digest) in FILES.items():
        p = recovery.WORK/name
        require(recovery.private(p).st_size == length and sha(p) == digest, 'other Apple input '+name)
    return tuple((recovery.WORK/k).read_bytes() for k in FILES)


def media_tree(original, record, *, secure_hashes=False, base_mount=False):
    vol = str(UUID(bytes=private_inputs()[3])).upper()
    xml = ('<dict><key>IOProviderClass</key><string>IOMedia</string><key>IOPropertyMatch</key>'
           f'<dict><key>UUID</key><string>{vol}</string></dict></dict>\0').encode('ascii')
    # This image contains one System volume. There is no volume group or Preboot.
    fields = {'root-matching': xml, 'boot-uuid': vol.encode('ascii')+bytes(1),
              'system-volume-auth-blob': record, 'osenvironment': b'recoveryos\0'}
    before = adt.decode(original)
    require(len(original) == 11644 and struct.unpack_from('<II', original, 320) == (11, 2) and
            not fields.keys() & before['/chosen'].keys() and
            original[10360:10412] == prop('RAMDisk', bytes(16)), 'unexpected root tree')
    # ARM APFS reads the volume payload from a child of /chosen. Use the
    # manifest-verified record as-is. Do not synthesize a snapshot or manifest.
    child = b''
    if secure_hashes:
        node = {'name': b'secure-boot-hashes\0',
                'system-volume-auth-blob': fields.pop('system-volume-auth-blob')}
        if base_mount:
            # Both keys describe the very same Apple BaseSystem, never a separate installed OS.
            node['base-system-volume-auth-blob'] = record
        child = struct.pack('<II', len(node), 0) + b''.join(prop(k, v) for k, v in node.items())
        require('/chosen/secure-boot-hashes' not in before, 'duplicate hash node')
        before['/chosen/secure-boot-hashes'] = node
    before['/chosen'].update(fields)
    mmap = before['/chosen/memory-map']
    mmap['DenaliBase'] = mmap.pop('RAMDisk')
    data = bytearray(original)
    struct.pack_into('<II', data, 320, 11+len(fields), 2+int(secure_hashes))
    data[10360:10412] = prop('DenaliBase', bytes(16))
    data[10252:10252] = b''.join(prop(k, v) for k, v in fields.items()) + child
    require((len(data) == 12528 if base_mount else len(data) <= 12288) and adt.decode(data) == before,
            'boot disk ADT')
    return bytes(data)


def disk(end, *, tree_pages=3):
    first, last, head, _ = private_inputs()
    require(first[1536:] == bytes(len(first)-1536) and last[512:-512] == bytes(len(last)-1024)
            and recovery.OFFSET == len(first) and recovery.SIZE == 3608576*512 and
            recovery.RAW_SIZE == len(first)+recovery.SIZE+len(last), 'GPT padding or disk size')
    data = {'prefix': first[:1536], 'suffix': last[:512]+last[-512:], 'nx_prefix': head}
    generated = '\n'.join('static const unsigned char '+key+'[]={'+','.join(map(str, value))+'};'
                          for key, value in data.items())
    require(tree_pages in (3, 4), 'unexpected device tree allocation')
    address = rk.BASE + end + (1 + tree_pages)*4096
    used = (address + recovery.SIZE + rk.TRUST_BYTES + 16383) & -16384
    require(used == rk.BASE + rk.memory(end)[0], 'different aligned boot image size')
    return ((PROBE/'DenaliRecoveryDisk.cpp').read_text() + '\nnamespace denalibase {\n' + generated +
            f'\nstatic constexpr UInt64 denali_image_address={address:#x}ULL;\n}}\n'+
            (PROBE/'denali_base_disk.inc').read_text())


def sources(end):
    out = mount.sources(end)
    out['DenaliRecoveryDisk.cpp'] = disk(end)
    service = (PROBE/'DenaliRecoveryStorage.cpp').read_text()
    service = one(service, 'The recovery root itself is XNU\'s md0.', 'BaseSystem is published as a second disk.')
    service = one(service, 'static IOService *samsung;', '''static IOService *samsung;
static IOService *appleBase;
extern "C" IOService *denali_base_disk(void);''')
    out['DenaliRecoveryStorage.cpp'] = one(service, '    samsung=denali_recovery_disk();', '''    appleBase=denali_base_disk();
    if (!appleBase || !appleBase->init() || !appleBase->attach(provider) || !appleBase->start(provider)) {
        d91_note(247,0x07000000);
        panic("Denali recovery: boot media start");
    }
    samsung=denali_recovery_disk();''')
    cpu = one(out['ArmCpu.cpp'], 'static unsigned log_index, log_seen, log_found;', '''static unsigned log_index, log_seen, log_found;
static unsigned base_seen;
extern "C" void denali_base_note(unsigned);
extern "C" void denali_base_note(unsigned mask) {
    __atomic_fetch_or(&base_seen,mask,__ATOMIC_RELAXED);
}''')
    cpu = one(cpu, '    hex(first+45,n);', '''    hex(first+45,n);
    memcpy(first+56,"MEDIA",5);
    hex(first+62,__atomic_load_n(&base_seen,__ATOMIC_RELAXED));''')
    cpu = one(cpu, 'FIND RAM ROOT', 'MATCH BASESYSTEM')
    out['ArmCpu.cpp'] = one(cpu, 'if (n==228 || n==229 || n==238 || n==249) log_rows(base);',
                           'if (n==227 || n==228 || n==229 || n==238 || n==249) log_rows(base);')
    return out


def storage(dest, env):
    return rk.storage(dest, env, disk_source=dest/'DenaliRecoveryDisk.cpp',
                      service_source=dest/'DenaliRecoveryStorage.cpp')


if __name__ == '__main__':
    os.umask(0o077)
    require(sys.argv[1:] == ['--build'] and 'rd=' not in loader.arguments('Y96'), 'only Y96')
    loader.recovery_tree('Y96')
    work = rk.build(142721024, generate=sources, extra_units=EXTRA, tag='y96', storage_inputs=storage)
    loader.package(work, sources, 'Y96')
