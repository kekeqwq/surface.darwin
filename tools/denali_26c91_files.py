"""Read the restore set without mounting. Inventory real startup files and plan FAT32 transfer boundaries."""
import volume_files as contents
import json
import os
from pathlib import Path
import plistlib
import struct
from uuid import UUID

import apfs_checkpoint as apfs
import denali_26c91_images as raw
import denali_26c91_profile as abi
import install_apfs
import os_catalog
import os_startup as startup
import volume_seal as seal
from denali_protection_evidence import record
from r0 import require,sha,toml
from sources import ROOT

EVIDENCE=ROOT/'evidence/denali-26c91-images.json'
INPUT='95fd182cc7c7ea87507af9865344cb2f9e81aca81b3a26475a470cb2b30c79da'
OUT=ROOT/'evidence/denali-26c91-files.json'
PAGE=4096
PART=1<<30
MAIN_BLOCKS=3513856


class Selection:
    """Look up fixed startup paths in the current object map. Do not retain the 46k node catalog."""
    def __init__(self,read,root,xid,objects,blocks):
        self.read,self.root,self.xid,self.objects,self.blocks=read,root,xid,objects,blocks
        self.attrs,self.inodes,self.runs={},{},{}
        self.lookups=set()

    def records(self,ident,kind):
        want=ident,kind
        visited=set()

        def walk(oid,height=None,minimum=None):
            require(oid not in visited and len(visited)<2048,'catalog lookup exceeded tree bounds')
            visited.add(oid)
            version,flags,index=self.objects[oid]
            page=self.read(index)
            root=height is None
            require(not flags and version<=self.xid and
                    seal.object_header(page,oid,version,2 if root else 3,14)==version,'catalog page header')
            level,rows=seal.entries(page,root,False,height,plain=True)
            require(root or rows[0][0]==minimum,'mismatched child minimum')
            bounds=[os_catalog.split(key) for key,_ in rows]
            require(bounds==sorted(bounds),'catalog order')
            for i,(key,value) in enumerate(rows):
                if bounds[i]>want:
                    break
                if level:
                    if i+1<len(rows) and bounds[i+1]<want:
                        continue
                    require(len(value)==8,'nonstandard child')
                    yield from walk(seal.u64(value,0),level-1,key)
                elif bounds[i]==want:
                    yield key,value

        yield from walk(self.root)

    def lookup(self,path,kind,*,absent=False):
        parts=path.split('/')
        require(parts[0]=='' and all(p not in ('','.','..') for p in parts[1:]),'invalid path')
        ident=2
        for i,component in enumerate(parts[1:],1):
            found=[]
            for key,value in self.records(ident,9):
                require(len(key)>=14 and (struct.unpack_from('<I',key,8)[0]&1023)==len(key)-12 and
                        len(value) in (18,34),'unexpected directory row')
                if os_catalog.name(key[12:])==component:
                    found.append(struct.unpack_from('<QQH',value))
            last=i==len(parts)-1
            if last and absent:
                require(not found,'unexpected startup path')
                return None
            require(len(found)==1 and found[0][2]==(kind if last else 4),'wrong item '+path)
            ident=found[0][0]
        self.lookups.add(path)
        if ident in self.inodes:
            return ident
        (key,inode),=self.records(ident,3)
        require(len(key)==8 and len(inode)>=108 and seal.u64(inode,8)==ident and inode[81]>>4==kind,'inode')
        self.inodes[ident]=inode
        for key,value in self.records(ident,4):
            contents.attribute(self.attrs,ident,key,value,extra=(os_catalog.FIRM,os_catalog.ALT))
        if kind==8:
            _,stream,_,allocated,_=contents.file_info(inode,self.attrs.get(ident,{}),os_volume=True)
            runs=[]
            offset=0
            for key,value in self.records(stream,8):
                require(len(key)==16 and len(value)==24 and seal.u64(key,8)==offset,'file extent offset')
                size,block,crypto=struct.unpack('<3Q',value)
                require(not crypto and 0<size<=allocated-offset and not size%PAGE and
                        0<block<=self.blocks-size//PAGE,'file extent range')
                runs.append((block,size//PAGE))
                offset+=size
            require(allocated==offset and runs,'incomplete startup file')
            self.runs[stream]=runs
        return ident


def os_files(read,blocks):
    require(blocks==MAIN_BLOCKS and sha(Path(os_catalog.__file__))==
            '02ec8b38a3e15d5357b25dc4c5ba244ecf46de8b224a89df1f7d797905b4ecda','OS catalog source')
    nx,_=apfs.checkpoint(read,blocks)
    oid,=nx.fs_oids
    volume=seal.mapped(read,seal.omap(read,nx.omap,nx.xid,blocks),oid,13)
    require(nx.xid==630 and struct.unpack_from('<3Q',volume,40)==(18,0,1) and
            struct.unpack_from('<3I',volume,116)==(2,0x40000002,0x40000002) and
            struct.unpack_from('<H',volume,964)==(1,) and not any(volume[1008:1040])
            and not seal.u64(volume,216),'unexpected OS System role or snapshot')
    objects=seal.omap(read,seal.u64(volume,128),nx.xid,blocks)
    require(len(objects)==46763 and all(not v[1] for v in objects.values()),'OS object map')
    catalog=Selection(read,seal.u64(volume,136),nx.xid,objects,blocks)
    sample=startup.Samples(catalog,read)
    version=plistlib.loads(sample.file(startup.CORE+'SystemVersion.plist'))
    require((version['ProductName'],version['ProductVersion'],version['ProductBuildVersion'])==
            ('macOS',raw.VERSION,raw.BUILD),'wrong OS version in SystemVersion.plist')
    base=startup.paths(catalog)
    links=startup.firmlinks(catalog,sample.file(startup.FIRMLINKS))
    for name,path in startup.PROGRAMS.items():
        data=sample.file(path,executable=True)
        require(data[:4] in (bytes.fromhex('cafebabe'),bytes.fromhex('cafebabf'),bytes.fromhex('cffaedfe')),
                'wrong Mach-O '+name)
    return {'version':version['ProductVersion'],'build':version['ProductBuildVersion'],
            'catalog_nodes':len(objects),'selected_paths':len(catalog.lookups),
            'layout':base,'firmlinks':links,'startup_files':sample.samples}


def parts(path,label,reference):
    # Stream once when copying to removable media, with no local duplicate files.
    length=raw.private(path).st_size
    require(length==reference['bytes'] and length%4096==0,'image length')
    prefix={'OS':'OS','App':'APP','SystemOS':'SYS'}[label]
    return [{'name':f'{prefix}{i:02d}.BIN','offset':off,'bytes':min(PART,length-off)}
            for i,off in enumerate(range(0,length,PART))]


def inventory():
    require(sha(EVIDENCE)==INPUT and os.geteuid(),'previous image qualification')
    images=json.loads(EVIDENCE.read_bytes())['images_compared_to_manifest_sha384']
    profile=toml(abi.load(raw.BASE,'profile.toml'))['root']
    items=raw.index()
    results={}
    for key in ('OS',raw.SYSTEM,raw.APP):
        label=raw.LABELS[key]
        path=raw.BASE/(items[key]['path'] if key==raw.APP else label+'.raw.dmg')
        source=images[key]
        require(source['sha384']==items[key]['sha384'] and
                source['sha256']==profile[label.lower()+'_image_sha256'],'different profile')
        vol,=install_apfs.image_inventory(path)
        require(vol.identity==UUID(profile[label.lower()+'_volume_uuid']).bytes and
                vol.group==bytes(16) and vol.role==int(key=='OS') and vol.snapshots==0 and
                vol.sealed_flag==bool(vol.integrity_oid)==(key!='OS'),'wrong APFS role')
        doc={'uuid':str(UUID(bytes=vol.identity)),'role':vol.role,'sealed_flag':vol.sealed_flag,
             'group':False,'snapshots':vol.snapshots,'bytes':source['bytes'],'sha256':source['sha256']}
        if key=='OS':
            doc['contents']=apfs.image(path,os_files)
            print('SystemVersion.plist and startup files',doc['contents']['version'],doc['contents']['build'],flush=True)
        doc['parts']=parts(path,label,source)
        results[label]=doc
        print(label,len(doc['parts']),source['bytes'],flush=True)
    return {'images_sha256':INPUT,'volumes':results,'total_bytes':sum(v['bytes'] for v in results.values()),
            'scope':'26C91 restore payload and FAT32 split points only. No APFS installation or system authorization.',
            'copied_to_usb':False,'installed':False,'erased':False,'boot_verified':False}


if __name__=='__main__':
    record(OUT,inventory())
