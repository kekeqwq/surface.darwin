"""Derive boot object locators from the exact Apple-installed source disk.

Use the Preboot directory for the selected System volume group. Resolve one
regular, single-extent IM4M. Its SHA-384 must match Apple's directory name.
This is a consistency check, not signature verification. Do not import the
installer's machine identity, policy, NVRAM or keys. No loose manifest input.
"""
from functools import lru_cache
import hashlib
import os
import re
import struct
import sys

import adt
import denali_26c91_bootstrap as cache
from denali_26c91_volumes import PAGE, completed, exact, installed_checkpoint, one, os_catalog, private, tree
from denali_26c91_yoga_source import CHUNK, fingerprint
from denali_protection_evidence import record
from r0 import require, sha
from sources import ROOT

WORK = ROOT/'build/z13-kernel-_ibj4230'
BASE = ROOT/'evidence/denali-26c91-z13-usb.json'
OUT = ROOT/'evidence/denali-26c91-preboot.json'
PIN = 'c1ca63a6a71189671326cc6dc16b2d3b2213f127e23ea86c340107ff04061d2d'


def verified_reader(fd, part, index):
    require((part['offset'],part['length'])==(index['source_offset'],index['length']), 'wrong APFS range')
    hashes = iter(index['chunk_sha256'])
    blocks = {}
    for run in index['runs']:
        start = run['source_relative']
        for off in range(start,start+run['length'],CHUNK):
            require(off==len(blocks)*CHUNK,'noncontiguous APFS index')
            blocks[off]=None if run['zero'] else next(hashes)
    require(next(hashes,None) is None and len(blocks)==(part['length']+CHUNK-1)//CHUNK,'bad index')

    @lru_cache(maxsize=8)
    def chunk(off):
        size = min(CHUNK,part['length']-off)
        data = b''.join(exact(fd,part['offset']+off+i,min(1<<20,size-i)) for i in range(0,size,1<<20))
        digest = blocks[off]
        require(data==bytes(len(data)) if digest is None else hashlib.sha256(data).hexdigest()==digest,
                'source chunk changed')
        return data

    def read(n):
        require(0<=n<part['length']//PAGE,'outside APFS source')
        pos = n*PAGE
        offset = pos%CHUNK
        return chunk(pos-offset)[offset:offset+PAGE]
    return read


def locate(read,part,group):
    count = part['length']//PAGE
    nx = installed_checkpoint(read,count)
    require(nx.xid==part['checkpoint'],'wrong Apple checkpoint')
    objects = tree.omap(read,nx.omap,nx.xid,count)
    preboot = one(part['volumes'],'Preboot')
    pages = (tree.mapped(read,objects,oid,13) for oid in nx.fs_oids)
    volume, = [v for v in pages if v[240:256]==cache.UUID(preboot['volume']).bytes]
    require(volume[32:36]==b'APSB' and not tree.u64(volume,56)&0x20,'unexpected Preboot container')
    mapping = tree.omap(read,tree.u64(volume,128),nx.xid,count)
    names, inodes, extents = {}, {}, {}
    for k,v in os_catalog.walk(read,tree.u64(volume,136),nx.xid,mapping):
        parent,kind = os_catalog.split(k)
        if kind==3:
            require(parent not in inodes,'duplicate inode')
            inodes[parent]=v
        if kind==8:
            extents.setdefault(parent,[]).append((tree.u64(k,8),tree.u64(v,0),tree.u64(v,8)))
        if kind==9:
            require(len(k)>12 and len(v)>=18 and struct.unpack_from('<I',k,8)[0]&1023==len(k)-12,
                    'bad directory entry')
            key = parent,os_catalog.name(k[12:])
            require(key not in names,'duplicate Preboot directory entry')
            names[key] = tree.u64(v,0),v[16]&15

    folder, = [name for (p,name) in names if p==2 and name.upper()==group]
    root, kind = names[2,folder]
    boot, mode = names[root,'boot']
    require(kind==mode==4,'wrong boot directory')
    label, = [name for (p,name) in names if p==boot and re.fullmatch('[0-9A-Fa-f]{96}',name)]
    current = boot
    for name,expected in ((label,4),('System',4),('Library',4),('Caches',4),('apticket.der',8)):
        current,kind = names[current,name]
        require(kind==expected,'unexpected boot object type')
    inode = inodes[current]
    require(os_catalog.inode_name(inode)=='apticket.der' and len(inode)==160,'unexpected manifest inode')
    length,allocated = struct.unpack_from('<QQ',inode,len(inode)-40)
    (offset,size,first), = extents[tree.u64(inode,8)]
    require(allocated==size==PAGE and offset==0 and 16<length<=PAGE,'unexpected manifest extent')
    raw = read(first)[:length]
    require(raw[:2]==b'\x30\x82' and int.from_bytes(raw[2:4],'big')+4==length and
            raw[4:10]==b'\x16\x04IM4M','unexpected boot manifest')
    digest = hashlib.sha384(raw).digest()
    require(digest.hex()==label.lower(),'boot object path does not match manifest')
    return {'apfs-preboot-uuid':group.encode('ascii')+b'\0',
            'boot-objects-path':(folder+'/boot/'+label).encode('ascii')+b'\0',
            'boot-manifest-hash':digest},length


def inputs():
    parts,index = cache.plan()
    part = parts['APFS']
    group = cache.inputs()['group']
    require(group==one(part['volumes'],'System')['group'].upper(),'different target volume group')
    image = completed(cache.INSTALL)
    before = fingerprint(private(image))
    with image.open('rb') as f:
        require(fingerprint(os.fstat(f.fileno()))==before,'different source')
        result = locate(verified_reader(f.fileno(),part,index['APFS']),part,group)
        require(fingerprint(os.fstat(f.fileno()))==before==fingerprint(private(image)),'source changed')
    return result


def extend(blob):
    from denali_26c91_recovery_boot import boot
    values,_ = inputs()
    original = adt.decode(blob)
    chosen = original['/chosen']
    require(len(blob)==12704 and struct.unpack_from('<II',blob,320)==(15,3) and
            chosen['boot-uuid']==values['apfs-preboot-uuid'] and not values.keys() & chosen.keys(),
            'unexpected System identity')
    data = bytearray(blob)
    struct.pack_into('<I',data,320,15+len(values))
    data[10252:10252] = b''.join(boot.prop(k,v) for k,v in values.items())
    chosen.update(values)
    require(len(data)==13040 and adt.decode(data)==original,'changed tree beyond Preboot metadata')
    return bytes(data)


if __name__=='__main__':
    os.umask(0o077)
    require(sys.argv[1:] in (['--build'],['--record']) and sha(BASE)==PIN,'only Z13 source')
    import denali_26c91_image_services as driver
    values,length = inputs()
    if sys.argv[1]=='--record':
        record(OUT,{'version':'27.3.1','build':'26C91','source':'Apple installer disk, System group Preboot',
                    'source_index_sha256':sha(cache.INSTALL/'source-chunks.json'),
                    'source_chunks_checked_on_read':True,'previous_receipt_sha256':PIN,
                    'manifest_kind':'IM4M','manifest_bytes':length,'directory_matches_sha384':True,
                    'chosen_field_sizes':{k:len(v) for k,v in values.items()},
                    'signature_verified_by_this_check':False,'hardware_execution':False,
                    'machine_identity_copied':False,'surface_disk_written':False})
    else:
        require(sha(WORK/(driver.PROFILE+'-fileset')/'kernel.macho')==
                'dfb04567b163195d10fcdf5aede199c0ae3d1e8186cc310d7caf3f4edc0ba8fc','different Z13')
        print('Recovery kernel', WORK.name, 'unchanged Z13',flush=True)
        driver.loader.package(WORK,driver.sources,'Z14')
