"""Associate the exact installed System and recovery payloads with their respective roles."""
import struct
from uuid import UUID

import adt
import denali_26c91_two_stage as dual
from denali_26c91_bootstrap import inputs, FILE, system
from denali_26c91_recovery_boot import boot, one, require, recovery, install, kernel, ROOT


def change(blob, key, old, new):
    a, b = boot.prop(key, old), boot.prop(key, new)
    require(len(a) == len(b) and blob.count(a) == 1, 'wrong ADT property '+key)
    return blob.replace(a, b)


def tree(blob, end, base_record):
    doc = inputs()
    snap = doc['snapshot'].encode('ascii')+b'\0'
    sys_record = system.system_record()
    require(sys_record != base_record and len(snap) == 85 and
            snap == b'com.apple.os.update-'+sys_record[16:48].hex().upper().encode()+b'\0', 'unrelated snapshot')
    original = adt.decode(blob)
    chosen = original['/chosen']
    memory = original['/chosen/memory-map']
    hashes = original['/chosen/secure-boot-hashes']
    old = str(UUID(bytes=dual.base.private_inputs()[3])).upper().encode()
    require(len(blob) == 12528 and chosen['boot-uuid'] == old+b'\0' and
            chosen['root-matching'].count(old) == 1 and hashes['base-system-volume-auth-blob'] == base_record
            and 'root-snapshot-name' not in chosen, 'unknown recovery tree')
    hashes['system-volume-auth-blob'] = sys_record
    blob = change(blob, 'system-volume-auth-blob', base_record, sys_record)
    for key, value in [('root-matching', chosen['root-matching'].replace(old, doc['volume'].encode())),
                       ('boot-uuid', doc['group'].encode()+b'\0')]:
        blob = change(blob, key, chosen[key], value)
        chosen[key] = value
    extra = struct.pack('<QQ', dual.address(end), doc['size'])
    mmap = 10252+884
    require(struct.unpack_from('<II', blob, mmap) == (3, 0) and
            struct.unpack_from('<II', blob, 320) == (14, 3), 'node geometry')
    data = bytearray(blob)
    struct.pack_into('<I', data, mmap, 4)
    data[mmap+56:mmap+56] = boot.prop('DenaliSystem', extra)
    memory['DenaliSystem'] = extra
    struct.pack_into('<I', data, 320, 15)
    data[10252:10252] = boot.prop('root-snapshot-name', snap)
    chosen['root-snapshot-name'] = snap
    require(len(data) == 12704 and adt.decode(data) == original, 'unexpected expanded tree')
    return bytes(data)


def source(src, tag, g):
    doc = inputs()
    size = doc['size']
    combined = recovery.SIZE+size
    require((g['used'], g['head']) == dual.memory(g['end'])[:2] and tag >= 'Z03', 'system payload geometry')
    header = (ROOT/'probe/denali_recovery_load.h').read_text()
    chunk = header[header.index('STATIC EFI_STATUS'):header.index('    if (done != Size')]
    chunk = one(chunk, 'Y91LoadRecovery', 'DenaliLoadSystem')
    chunk = one(chunk, '0x6e200000U', f'{size}U')
    chunk = one(chunk, 'Y91BASE.BIN', FILE)
    chunk = one(chunk, 'Loading Apple macOS Recovery 27.3.1 (26C91) from USB', 'Loading System snapshot metadata')
    chunk = one(chunk, 'Recovery %lu', 'System %lu').replace('L"Y91 ', 'L"'+tag+' ')
    chunk += r'''    if (done!=Size || CompareMem(data+512,"EFI PART",8) ||
        !hash_ok(data,(unsigned)Size,DenaliSystemHash)) return EFI_COMPROMISED_DATA;
    return EFI_SUCCESS;
}
'''
    marker = 'STATIC BOOLEAN Unprotected'
    src = one(src, marker, 'static '+install.arr('DenaliSystemHash',bytes.fromhex(doc['sha256']))+'\n'+chunk+'\n'+marker)
    for key in ('RamdiskExpandedSize = ', 'RamdiskBytes != '):
        src = one(src, key+str(recovery.SIZE)+'U', key+str(combined)+'U')
    src = one(src, '  Status = Y91LoadRecovery(Root,(VOID *)(UINTN)RamdiskAddress,RamdiskBytes);',
              f'''  Status = Y91LoadRecovery(Root,(VOID *)(UINTN)RamdiskAddress,{recovery.SIZE}U);
  if (!EFI_ERROR(Status)) {{
    if (RamdiskAddress+{recovery.SIZE}U != {dual.address(g["end"]):#x}ULL) {{
      Status=EFI_COMPROMISED_DATA; ShadowLine=__LINE__; goto Fail;
    }}
    Status=DenaliLoadSystem(Root,(VOID *)(UINTN)(RamdiskAddress+{recovery.SIZE}U),{size}U);
  }}''')
    src = one(src, 'TreeAddress+RamdiskOffset+8),RamdiskBytes);',
              f'TreeAddress+RamdiskOffset+8),{recovery.SIZE}U);')
    src = one(src, '))!=RamdiskBytes) {', f'))!={recovery.SIZE}U) {{')
    return src
