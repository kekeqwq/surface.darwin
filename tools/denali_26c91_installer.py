"""Cross-compile the Denali-only ARM64 installer. Links only with a complete 26C91 ESP and disk plan."""
import hashlib
import json
import os
import struct
import zlib
from pathlib import Path
import subprocess
import sys

import denali_26c91_esp as esp
import denali_26c91_target as target
import denali_ssd_file as old
from denali_26c91_target import WORK,pack,store
from denali_ssd_file import p,one
from r0 import require,sha
from sources import ROOT

SOURCE=ROOT/'probe/denali_26c91_install.c'
ARM=ROOT/'probe/denali_26c91_armsha.c'
OUT='SsdTen.efi'
INSTALL='WIPE-SAMSUNG-26C91-9A342E49'
AUDIT='READ-SAMSUNG-26C91-9A342E49'
GEN=WORK/'installer'


def arr(name,data):
    return 'const UINT8 '+name+'['+str(len(data))+']={\n'+',\n'.join(
        ','.join(str(v) for v in data[i:i+32]) for i in range(0,len(data),32))+'\n};\n'


def observed():
    require(all(sha(ROOT/k)==v for k,v in old.PINS.items()),'changed trial reader')
    src=(ROOT/'probe/denali_ssd_gpt.c').read_text()
    prefix=src[src.index('#include "pci_identity.h"'):src.index('static const char *run(void)')]
    prefix=one(prefix,'DENALI SSD 01    UEFI / READ ONLY    no XNU','Denali SSD10  /  macOS 27.3.1 26C91')
    prefix=one(prefix,'Media RO flag = 0   (writes NOT tested)','Media RO flag = 0')
    trial=(ROOT/'probe/denali_ssd_file.inc').read_text()
    trial=one(trial,'if (locate_trial(&fat,&start)) {',
              'if (locate_trial(&fat,&start) && start+2048U==0x80080U) {')
    trial=one(trial,'                    say("Separate extent check unavailable. No LBA claim.\\r\\n");',
              '                    err="OLD EXTENT OR FILE DATA";')
    trial=one(trial,'static EFI_GUID fs_id = EFI_FILE_SYSTEM_INFO_ID;','')
    return prefix+'#define TRIAL_CREATE 0\n'+trial


def disk_header():
    gpt,data=target.plan()
    require(sha(target.REPORT)==esp.PLAN and json.loads(target.REPORT.read_bytes())==data and
            data['new_gpt_entries_crc32']=='9a342e49','other partition identifiers')
    txt=''.join('static '+arr('d91_'+k,v) for k,v in gpt.items())
    txt+='static '+arr('d91_plan_hash',hashlib.sha256(b''.join(gpt.values())).digest())
    return txt


def data_header():
    # Same geometry and encoding as the pinned RamBlock direct store.
    import denali_26c91_data as data
    path=p.check('RamBlock')/'PersistOverlay.h'
    info=data.inspect(data.DATA)
    require(sha(path)=='090b8e97cfc056619ab8621d8f4b5e7e20025753d29f958a42a4cdaf0b832b2d' and
            info==json.loads(data.REPORT.read_text()) and info['logical']==64<<30,'unrecognized store layout')
    pages=info['logical']//4096
    blocks=(pages+32767)//32768
    first=target.END-(1024<<20)//512-8*(pages+blocks+1)
    require(first==1864089592 and blocks==512 and first>target.ROOT_END+8192,'Data store bounds')
    head=struct.pack('<8sIIQ32sI',b'SHNGDATA',1,64,pages,bytes.fromhex(info['seed_identity']),1)
    block=(head+struct.pack('<I',zlib.crc32(head))).ljust(4096,b'\0')
    return block,first,blocks


def plan_header():
    doc=target.inputs()
    txt=disk_header()
    header,first,blocks=data_header()
    txt+='static '+arr('d91_data',header)
    txt+=f'#define D91_DATA {first}ULL\n#define D91_BITS {blocks}U\n'
    txt+='static '+arr('d91_index_hash',bytes.fromhex(doc['index']['sha256']))
    txt+=f'static const CHAR16 d91_confirm[]=L"{INSTALL}", d91_audit[]=L"{AUDIT}";\n'
    txt+='#define D91_PINS 8350U\n'
    txt+='struct d91_span {CHAR16 *name;const char *label;unsigned length,first;UINT64 lba;};\n'
    txt+='static const struct d91_span d91_parts[]={\n'
    for name,row in doc['files'].items():
        lba=target.DATA+row['root_offset']//512 if row['root_offset'] is not None else 0
        txt+=('    {L"\\\\DENALI91\\\\'+name+'","'+name+'",'+str(row['length'])+'U,'+
              str(row['chunk_start'])+'U,'+str(lba)+'ULL},\n')
    return txt+('};\nextern const struct d91_span d91_esp;\nextern const UINT8 d91_boot_pins[],d91_boot_hash[32];\n'
                'extern const unsigned d91_boot_count;\n')


def tools(out):
    inc=p.check('edk2')/'MdePkg/Include'
    return [p.CC,*[k for k in p.probe.CROSS if k not in ('-Oz','-mgeneral-regs-only')],
            '-isystem',inc,'-isystem',inc/'AArch64','-fshort-wchar','-I',out,'-I',ROOT/'probe']


def digest_engine(out):
    import hashlib
    require(sha(ARM)=='6fee421045aa0d7b7ab27146598e8170cda7baa4834893667fa7cbed90e3fef2','other ARM SHA source')
    obj=out/'armsha.obj'
    subprocess.run([*tools(out),'-O3','-march=armv8-a+crypto',ARM,'-o',obj.name],cwd=out,check=True,timeout=60)
    raw=obj.read_bytes()
    # COFF TimeDateStamp is a build time. Compare every other byte,
    # including all code, relocations, sections and symbols.
    require(raw[:4]==bytes.fromhex('64aa0500') and len(raw)==827 and
            hashlib.sha256(raw[:4]+bytes(4)+raw[8:]).hexdigest()==
            'ce8c36c4ff36e46dbf58b90f245dc3bbdc2428658ba8cb502b2e85a559225d7c','ARM SHA object changed')
    return obj


def prepare(out=GEN):
    require(os.geteuid() and out.parent==WORK and WORK.resolve(strict=True)==WORK,'not a private work directory')
    out.mkdir(exist_ok=True)
    require(out.resolve(strict=True)==out and out.stat().st_uid==os.geteuid(),'private build required')
    (out/'d91_observed.h').write_text(observed())
    (out/'ssd_trial.h').write_text(old.header('DNA4C75E.BIN','75b22f11','af746724'))
    (out/'d91_plan.h').write_text(plan_header())
    digest_engine(out)
    common=tools(out)
    for source,name,flags in ((ROOT/'probe/pci_identity.c','pci',['-Oz','-mgeneral-regs-only']),
                              (SOURCE,'install',['-O2','-mgeneral-regs-only'])):
        subprocess.run([*common,*flags,source,'-o',name+'.obj'],cwd=out,check=True,timeout=60)


def link(dest,out=GEN):
    import denali_26c91_data as data
    item=esp.load(dest)
    require(item['contents_sha256'][esp.PAYLOAD+data.DATA.name]==sha(data.DATA) and
            'data-persist=2' in item['system_menu']['entry'][0]['args'].split() and
            'data-reset' not in json.dumps(item['system_menu']),'not the matching Data seed')
    prepare(out)
    doc='#include <Uefi.h>\n#include "d91_plan.h"\n'
    doc+='const struct d91_span d91_esp={L"\\\\'+esp.PACKAGE+'","BOOT",'+str(item['bytes'])+'U,0,2048ULL};\n'
    doc+=arr('d91_boot_pins',bytes.fromhex(''.join(item['chunk_sha256'])))
    doc+=arr('d91_boot_hash',bytes.fromhex(item['sha256']))
    doc+='const unsigned d91_boot_count='+str(len(item['chunk_sha256']))+'U;\n'
    (out/'boot.c').write_text(doc)
    subprocess.run([*tools(out),'-Oz','-mgeneral-regs-only','boot.c','-o','boot.obj'],cwd=out,check=True,timeout=60)
    objs=['pci.obj','armsha.obj','install.obj','boot.obj']
    subprocess.run([p.efi.LLD/'lld-link',*p.probe.LINK[:-3],'/base:0x140000000','/out:'+OUT,*objs],
                   cwd=out,check=True,timeout=60)
    return out/OUT


if __name__=='__main__':
    os.umask(0o077)
    require(len(sys.argv)==1,'no disk arguments')
    prepare()
    print('Prepared object files for ARM64. Link requires the real internal boot package.')
