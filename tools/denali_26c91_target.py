"""Generate only private GPT fragments and a fixed write plan for the Denali installer."""
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
from uuid import UUID,uuid4
import zlib

from denali_26c91_transfer import FIELD,INDEX,live,pack,store
from denali_protection_evidence import record
from r0 import require,sha,SP
from sources import ROOT

WORK=ROOT/'build/c91-install-QHb81sb8'
SOURCE=SP/'scripts/sp11_q1n1_flash_userdata.py'
SOURCE_SHA='1dccd90207438110e6d156016c0d152a3844e7b12806678ce0167325777ce424'
REPORT=ROOT/'evidence/denali-26c91-disk-plan.json'
ESP=UUID('c12a7328-f81f-11d2-ba4b-00a0c93ec93b')
APFS=UUID('7c3457ef-0000-11aa-aa11-00306543ecac')
COUNT=2000409264
LAST=COUNT-1
BOOT=2048
NBOOT=2097152
DATA=BOOT+NBOOT
END=((LAST-32)//2048)*2048
JOURNAL=BOOT-8
ROOT_BYTES=17507024896
ROOT_END=DATA+ROOT_BYTES//512
PRIOR_END=1822720
NAMES=('pmbr','primary','backup','entries')
CHUNK=2<<20


def inputs():
    require(os.geteuid() and WORK.resolve(strict=True)==WORK and WORK.stat().st_uid==os.geteuid() and
            sha(SOURCE)==SOURCE_SHA and sha(live.OUTPUT)==FIELD and sha(pack.PARTS)==INDEX and
            sha(pack.vroot.EVIDENCE)==pack.WINDOWS,'not the qualified inputs')
    seen=json.loads(live.OUTPUT.read_bytes())
    require(seen['native_media_read_verified'] and seen['native_media_write_verified'] and
            seen['frame']['observation']['step']==198 and seen['verified_restore_bytes']==65536 and
            seen['table_crc32']=='af746724' and seen['namespace']==1 and seen['sector_bytes']==512,
            'missing hardware write and restore')
    doc=json.loads(pack.PARTS.read_bytes())
    require(doc['version']=='27.3.1' and doc['build']=='26C91' and doc['chunk_bytes']==CHUNK and
            doc['root_bytes']==ROOT_BYTES and END==2000408576 and DATA==2099200 and
            34<JOURNAL<BOOT<PRIOR_END<DATA<ROOT_END<END-2048*1024<END<=LAST-32,'disk geometry')
    return doc


def protective():
    sector=bytearray(512)
    struct.pack_into('<8BII',sector,446,0,0,2,0,0xee,255,255,255,1,LAST)
    sector[510:]=b'\x55\xaa'
    return bytes(sector)


def build(ids):
    disk,esp,root=map(UUID,ids)
    require(len({disk,esp,root,ESP,APFS})==5 and all(x.version==4 for x in (disk,esp,root)),
            'need three different new partition identifiers')
    table=bytearray(16384)

    def part(i,kind,key,start,stop,name):
        require(1<=i<=128 and BOOT<=start<stop<=END and not (start|stop)%2048,'partition bounds')
        struct.pack_into('<16s16sQQQ72s',table,(i-1)*128,kind.bytes_le,key.bytes_le,start,stop-1,0,
                         name.encode('utf-16le'))

    part(1,ESP,esp,BOOT,DATA,'EFI System Partition')
    # The SP11 storage provider expects entry 6 with the APFS type and "userdata".
    # This partition holds SHNGROOT v2. The APFS containers start at the declared
    # object offsets, never at the first byte of this partition itself.
    part(6,APFS,root,DATA,END,'userdata')

    def header(cur,other,array):
        sector=bytearray(512)
        struct.pack_into('<8sIIIIQQQQ16sQIII',sector,0,b'EFI PART',0x10000,92,0,0,cur,other,
                         BOOT,END-1,disk.bytes_le,array,128,128,zlib.crc32(table))
        struct.pack_into('<I',sector,16,zlib.crc32(sector[:92]))
        return bytes(sector)

    return dict(pmbr=protective(),primary=header(1,LAST,2),backup=header(LAST,1,LAST-32),entries=bytes(table))


def check(gpt):
    require(list(gpt)==list(NAMES) and gpt['pmbr']==protective(),'PMBR')
    entries=gpt['entries']
    require(len(entries)==16384 and not any(entries[128:640]+entries[768:]),'unexpected partitions')
    for name,lba,alt,tab in (('primary',1,LAST,2),('backup',LAST,1,LAST-32)):
        buf=bytearray(gpt[name])
        crc=int.from_bytes(buf[16:20],'little')
        buf[16:20]=bytes(4)
        require(len(buf)==512 and not any(buf[92:]) and zlib.crc32(buf[:92])==crc and
                struct.unpack_from('<8s4I4Q',buf)==(b'EFI PART',65536,92,0,0,lba,alt,2048,2000408575)
                and buf[56:72]==gpt['primary'][56:72] and
                struct.unpack_from('<QIII',buf,72)==(tab,128,128,zlib.crc32(entries)),'header CRC or bounds')
    for off,kind,start,last,name in ((0,ESP,2048,2099199,'EFI System Partition'),
                                      (640,APFS,2099200,2000408575,'userdata')):
        e=entries[off:off+128]
        require(UUID(bytes_le=e[:16])==kind and any(e[16:32]) and
                struct.unpack_from('<QQQ',e,32)==(start,last,0) and
                e[56:]==name.encode('utf-16le').ljust(72,b'\0'),'entry or label')


def plan():
    doc=inputs()
    keys=WORK/'gpt-ids.json'
    if not keys.exists():
        store(keys,[str(uuid4()) for _ in range(3)])
    gpt=build(json.loads(keys.read_bytes()))
    check(gpt)
    digest={k:hashlib.sha256(v).hexdigest() for k,v in gpt.items()}
    table_crc=zlib.crc32(gpt['entries'])
    require(table_crc not in (0,0xaf746724),'new GPT CRC')
    spans=[]
    hashes=0
    for name,row in doc['files'].items():
        pos=row['root_offset']
        require(row['chunk_start']==hashes and row['chunks']==(row['length']+CHUNK-1)//CHUNK,'chunk order')
        hashes+=row['chunks']
        if pos is None:
            require(name==pack.BUNDLE and row['length']==1712,'unexpected boot object')
            continue
        a=DATA+pos//512
        b=a+row['length']//512
        require(DATA<=a<b<=ROOT_END and not (row['length']|pos)%4096 and
                all(a>e or b<=s for _,s,e in spans),'overlap')
        spans.append([name,a,b-1])
    spans.sort(key=lambda v:v[1])
    require(len(spans)==22 and spans[0]==[pack.LAYOUT,DATA,DATA+7] and hashes==8350 and
            spans[1][1]==DATA+2048 and spans[-1][2]<ROOT_END,'install ranges')
    return gpt,dict(scope='Layout for this test Surface only. No boot, disk access or writes.',
            field_sha256=FIELD,transfer_sha256=INDEX,build='26C91',release='27.3.1',
            sp11_layout_reference_sha256=SOURCE_SHA,old_gpt_entries_crc32='af746724',
            new_gpt_entries_crc32=f'{table_crc:08x}',new_gpt_sha256=digest,
            sectors=COUNT,sector_bytes=512,installer_record_lba=[JOURNAL,BOOT-1],
            esp_entry=1,esp_lba=[BOOT,DATA-1],userdata_entry=6,userdata_lba=[DATA,END-1],
            userdata_format='SP11 SHNGROOT v2 with three APFS windows and three signed-policy hash tables',
            root_span_bytes=ROOT_BYTES,objects_lba_inclusive=spans,private_key_included=False,
            repartition_removes='Original ESP and NixOS LUKS/ZFS partitions',secure_erase=False,
            firmware_boot_order_change=False,installed=False)


if __name__=='__main__':
    os.umask(0o077)
    require(len(sys.argv)==1,'fixed layout')
    record(REPORT,plan()[1])
