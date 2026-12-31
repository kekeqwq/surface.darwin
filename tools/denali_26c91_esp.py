"""Assemble a 1 GiB FAT32 ESP for a Surface. Temporary regular files only, no mounted devices."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
import tomllib
import zlib

import esp_fat
import denali_26c91_target as target
from denali_26c91_images import private
from denali_26c91_target import WORK,BOOT,NBOOT,CHUNK,live,pack,store
from r0 import require,sha
from sources import ROOT

PLAN='a039e83416677aa9ab6f9b38af11c5cbd1e53bc07824cee87adcf604bd2a4814'
PREVIOUS=ROOT/'build/timer-echo-bundle-9cv3mkgt/synthetic/EFI/BOOT/BOOTAA64.EFI'
BOOT_FILE='EFI/BOOT/BOOTAA64.EFI'
CFG='EFI/UNIXNU/unixnu.toml'
PAYLOAD='EFI/UNIXNU/PAYLOADS/'
PACKAGE='D91BOOT.BIN'
BOOT_SHA='33ea3f5bb7a8707b00ad229c766c6bcd839633885d535574185a8bfd5c1db2ac'


def system_files():
    require(sha(target.REPORT)==PLAN and target.plan()[1]==json.loads(target.REPORT.read_bytes())
            and sha(live.WORK/'usb-readback.json')==live.RAW,'not this installation')
    source=json.loads((live.WORK/'usb-readback.json').read_bytes())['read_only_remount_sha256']
    require(private(PREVIOUS).st_size==99328 and sha(PREVIOUS)==BOOT_SHA==source[BOOT_FILE],
            'different firmware fallback')
    bundle=pack.vroot.OUT/pack.BUNDLE
    require(private(bundle).st_size==1712 and sha(bundle)==
            json.loads(pack.PARTS.read_bytes())['files'][pack.BUNDLE]['sha256'],'policy headers')
    return {BOOT_FILE:PREVIOUS,PAYLOAD+pack.BUNDLE:bundle}


def command(name,disk,*args):
    tool=shutil.which(name)
    require(name in ('mformat','mmd','mcopy') and tool and disk.parent.parent==WORK and
            disk.name=='esp.raw' and disk.parent.resolve(strict=True)==disk.parent,'image tooling')
    env={'HOME':str(disk.parent),'LC_ALL':'C','TZ':'UTC','MTOOLSRC':'/dev/null'}

    return subprocess.check_output([tool,'-i',disk,*args],stdin=subprocess.DEVNULL,env=env,timeout=120)


def canonical_short_names(disk):
    # Mtools may emit a redundant long-name slot for every uppercase 8.3
    # entry. In the private image only, rebuild the three fixed directories
    # from their exact short records. Preserve all payload long names.
    require(disk.parent.parent==WORK and disk.name=='esp.raw' and disk.resolve(strict=True)==disk,
            'unexpected ESP scratch image')
    with disk.open('r+b') as f:
        def read(lba,n):
            f.seek(lba*512)
            return f.read(n*512)
        fat=esp_fat.Fat(read,NBOOT)
        expected=((b'DENALI91   ',b'EFI        '),
                  (b'.          ',b'..         ',b'BOOT       ',b'UNIXNU     '),
                  (b'.          ',b'..         ',b'BOOTAA64EFI'))
        cluster=fat.root
        seen=set()
        for i,names in enumerate(expected):
            require(cluster not in seen and fat.next(cluster)>=0x0ffffff8,'unexpected directory chain')
            seen.add(cluster)
            lba=fat.data+(cluster-2)*fat.spc
            block=read(lba,fat.spc)
            short=[]
            for j in range(0,len(block),32):
                v=block[j:j+32]
                if not v[0]:
                    require(not any(block[j:]),'directory tail')
                    break
                if v[11]==15:
                    require(v[0]==65 and v[12]==0 and v[26:28]==bytes(2) and j+64<=len(block),
                            'unexpected multi-slot long name')
                    alias=(v[1:11]+v[14:26]+v[28:32]).decode('utf-16le').split('\0')[0]
                    base,ext=block[j+32:j+40].rstrip(),block[j+40:j+43].rstrip()
                    require(alias==(base+(b'.'+ext if ext else b'')).decode('ascii'),'different VFAT name')
                else:
                    short.append(v)
            require(tuple(v[:11] for v in short)==names,'noncanonical boot directory')
            f.seek(lba*512)
            f.write(b''.join(short).ljust(len(block),b'\0'))
            if i<2:
                item=short[i+1]
                require(item[11]==16 and not item[12],'directory flags')
                cluster=fat.cluster((int.from_bytes(item[20:22],'little')<<16)|int.from_bytes(item[26:28],'little'))
        f.flush()
        os.fsync(f.fileno())


def prefix_size(f):
    def read(lba,n):
        f.seek(lba*512)
        return f.read(n*512)

    fat=esp_fat.Fat(read,NBOOT)
    boot=read(0,1)
    require(fat.spc==8 and struct.unpack_from('<I',boot,28)[0]==BOOT and fat.root==2 and
            read(1,1)[:4]==b'RRaA' and read(1,1)[484:488]==b'rrAa','wrong FAT32 BPB')
    node=esp_fat.Object(fat.root,0,True)
    for name in (b'EFI        ',b'BOOT       ',b'BOOTAA64EFI'):
        node=fat.lookup(node,name)
    require(not node.directory and node.length==99328 and
            hashlib.sha256(b''.join(fat.chain(node))[:node.length]).hexdigest()==BOOT_SHA,
            'firmware fallback path')
    table=read(fat.reserved,fat.stride)
    require(table==read(fat.reserved+fat.stride,fat.stride),'FAT mirror')
    clusters=[i for i in range(2,fat.top+1) if struct.unpack_from('<I',table,i*4)[0]&0xfffffff]
    require(clusters[0]==2 and max(clusters)<fat.top and
            not any(table[4*(fat.top+1):]),'unexpected allocation')
    end=(fat.data+(max(clusters)-1)*fat.spc)*512
    n=(end+4095)&-4096
    require(4<<20 <= n < NBOOT*512 and n>=end,'boot package too large')
    return n,len(clusters)


def assemble(dest,boot_files):
    require(dest.parent==WORK and dest.resolve(strict=True)==dest and not os.path.lexists(dest/PACKAGE),
            'new private output directory required')
    src=system_files()
    require(CFG in boot_files and not set(src)&set(boot_files) and len(boot_files)<20 and
            all(k==CFG or (k.startswith(PAYLOAD) and re.fullmatch('[a-zA-Z0-9][a-zA-Z0-9_.-]{0,55}',k[len(PAYLOAD):]))
                for k in boot_files),'boot file list')
    src.update(boot_files)
    require(len(set(k.upper() for k in src))==len(src) and
            all(0<private(p).st_size<1<<30 for p in src.values()),'ambiguous name or size')
    boot_config=tomllib.loads(src[CFG].read_text())
    require(boot_config['version']==1 and boot_config['kits']=={'autoload':False}
            and boot_config['entry'] and boot_config['boot']['default']==boot_config['entry'][0]['id']
            and boot_config['entry'][0]['type']=='xnu','need internal XNU default')
    for item in boot_config['driver']+boot_config['entry']:
        path=item['path']
        require(path.startswith('Payloads/') and PAYLOAD+path.split('/',1)[1] in src and
                'install' not in path.lower(),'no installer on internal disk')
    pins={k:sha(v) for k,v in src.items()}
    with tempfile.TemporaryDirectory(dir=WORK,prefix='esp-image-') as tmp:
        disk=Path(tmp)/'esp.raw'
        serial=f"{zlib.crc32(target.plan()[0]['primary']):08x}"
        command('mformat',disk,'-C','-F','-t','1024','-h','64','-n','32','-c','8','-H',str(BOOT),
                '-N',serial,'-v','DENALI91','::')
        require(private(disk).st_size==NBOOT*512,'wrong ESP image size')
        for name in ('EFI','EFI/BOOT','EFI/UNIXNU','EFI/UNIXNU/PAYLOADS'):
            command('mmd',disk,'::/'+name)
        for rel,path in src.items():
            command('mcopy',disk,'-n',path,'::/'+rel)
        canonical_short_names(disk)
        for rel,path in src.items():
            data=command('mcopy',disk,'::/'+rel,'-')
            require(len(data)==private(path).st_size and hashlib.sha256(data).hexdigest()==pins[rel],
                    'wrong ESP content '+rel)
            del data
        chunks=[]
        full=hashlib.sha256()
        with disk.open('rb') as f,(dest/PACKAGE).open('xb') as out:
            n,clusters=prefix_size(f)
            f.seek(0)
            for pos in range(0,n,CHUNK):
                data=f.read(min(CHUNK,n-pos))
                require(len(data)==min(CHUNK,n-pos),'short ESP input')
                full.update(data)
                chunks.append(hashlib.sha256(data).hexdigest())
                out.write(data)
            out.flush()
            os.fsync(out.fileno())
        require(private(dest/PACKAGE).st_size==n and sha(dest/PACKAGE)==full.hexdigest(),
                'ESP prefix digest')
    result={'disk_plan_sha256':PLAN,'path':PACKAGE,'sha256':full.hexdigest(),'bytes':n,
            'chunk_sha256':chunks,'fat32_clusters_used':clusters,'partition_bytes':NBOOT*512,
            'zero_tail_bytes':NBOOT*512-n,'contents_sha256':pins,'system_menu':boot_config}
    store(dest/'esp.json',result)
    return result


def load(dest):
    require(dest.parent==WORK and dest.resolve(strict=True)==dest,'wrong package path')
    system_files()
    info=json.loads((dest/'esp.json').read_bytes())
    require(info['disk_plan_sha256']==PLAN and info['contents_sha256'][BOOT_FILE]==BOOT_SHA and
            info['path']==PACKAGE and private(dest/PACKAGE).st_size==info['bytes'] and
            sha(dest/PACKAGE)==info['sha256'],'changed boot prefix')
    with (dest/PACKAGE).open('rb') as f:
        require([hashlib.sha256(x).hexdigest() for x in iter(lambda:f.read(CHUNK),b'')]==info['chunk_sha256'],
                'boot chunk index')
    return info
