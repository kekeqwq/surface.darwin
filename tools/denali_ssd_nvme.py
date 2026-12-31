"""Build one manual read-only Surface EFI application for the SSD04 successor."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import tomllib

import denali_ssd_file as base
import denali_ssd_dma as prev
import denali_ssd_dma_live as live
from denali_ssd_file import p, PAYLOAD, store, one, usb
from r0 import require, sha
from sources import ROOT

HARDWARE='b408aacbf8adbd41b4162511accc49f6e2562b8fbef88cd9b6067a5e4413c8c7'
SWITCH=usb.MenuSwitch('ssd-nvm',170)
DRIVER='SsdNvm.efi'
FILES={PAYLOAD+DRIVER,usb.ACTIVE}
TITLE='SSD06 - NVMe Identify and read 64 KiB'
PINS=prev.PINS|{'tools/denali_ssd_dma.py':'e4d0a5ae5775e2fc4211ec240afe8e60bf0286834a6e34ab5dafa34b98f0acfc'}


def inputs():
    receipt=live.WORK/'usb-readback.json'
    require(os.geteuid() and sha(live.OUTPUT)==HARDWARE and sha(live.receipt.OUTPUT)==live.USB and
            sha(receipt)==live.RAW and all(sha(ROOT/k)==v for k,v in PINS.items()),'different build or evidence')
    before=json.loads(receipt.read_bytes())['read_only_remount_sha256']
    require(len(before)==SWITCH.prior_count and before[usb.ACTIVE]==sha(live.WORK/'overlay'/usb.ACTIVE) and
            set(before)&(FILES|{SWITCH.backup,SWITCH.pending})=={usb.ACTIVE}, 'unrelated menu')
    observed=json.loads(live.OUTPUT.read_bytes())
    require(observed['mapping_released'] and observed['first_lba']=='0x80080' and
            observed['protocol_commands_submitted_by_probe']==0,'unexpected predecessor')
    return before


def menu():
    old=(live.WORK/'overlay'/usb.ACTIVE).read_text()
    entry=f'''[[entry]]
id = "ssd-nvm"
title = "{TITLE}"
type = "efi"
path = "Payloads/{DRIVER}"
confirm = "Check PCI mappings and read the internal test file with NVMe. Continue?"

'''
    head,_,*rest=old.split('[[entry]]')
    text=head+entry+'[[entry]]'+'[[entry]]'.join(rest)
    doc=tomllib.loads(text)
    cmd=doc['entry'].pop(0)
    before=tomllib.loads(old)
    require(before['entry'].pop(0)['id']=='ssd-dma' and doc==before and doc['boot']=={'timeout':-1,'default':'cpu-features'} and
            cmd['path']=='Payloads/'+DRIVER and cmd['type']=='efi' and 'SsdNew.efi' not in text,
            'unintended entry')
    return text


def sources():
    common=prev.sources()
    app=one(common['app05.c'],'SSD 05   PCI DMA / NVMe  READ ONLY','SSD 06   PCI DMA / NVMe  READ ONLY')
    app=one(app,'SSD05 STOP','SSD06 STOP')
    app=one(app,'SSD05 PASS','SSD06 PASS')
    app=one(app,'#include "denali_ssd_dma.inc"','#include "transport06.inc"')
    dma=(ROOT/'probe/denali_ssd_dma.inc').read_text()
    prefix=dma[dma.index('    if (!n->Mode'):dma.index('    if (!packet05(n,b,0))')]
    dma=one(dma,prefix,r'''    stage05=6;
    if (!n->Mode || !n->PassThru) return "NO MODE / METHOD";
    number("PassThru flags ",n->Mode->Attributes,4);
    number("  align ",n->Mode->IoAlign,8);
    number("  version ",n->Mode->NvmeVersion,8);
    say("\r\n");
    /* EDK2 NvmExpressDxe declares PHYSICAL and LOGICAL together. Require
     * the physical capability and the exact PCI parent of NS1. */
    stage05=7;
    if (!(n->Mode->Attributes&EFI_NVM_EXPRESS_PASS_THRU_ATTRIBUTES_PHYSICAL))
        return "NO PHYSICAL NS";
    if (n->Mode->IoAlign>PAGE || (n->Mode->IoAlign & (n->Mode->IoAlign-1)))
        return "IO ALIGN";
''')
    iort=(ROOT/'probe/denali_ssd_iort.h').read_text()
    iort=one(iort,'maps, hits, destination;','maps, hits, destination, sid, flags, model;\n    UINT64 base;')
    iort=one(iort,'reference=gtdt_u32(e+12);','''reference=gtdt_u32(e+12);
            if (gtdt_u32(e+8)>0xffffffffU-(0x100U-low)) return 0;
            r->sid=gtdt_u32(e+8)+0x100U-low;''')
    iort=one(iort,'r->destination=t[pos];','''r->destination=t[pos];
            if (t[pos]==4) {
                if (t[pos+1]+256U*t[pos+2]<44) return 0;
                r->base=gtdt_u64(t+pos+16);
                r->flags=gtdt_u32(t+pos+24);
                r->model=gtdt_u32(t+pos+40);
            }''')
    pci=one(common['pci05.inc'],'#include "denali_ssd_iort.h"','#include "iort06.h"')
    pci=one(pci,'number("  RID0100 -> type ",route.destination,2);',r'''number("  RID0100 -> type ",route.destination,2);
        if (route.destination==4) {
            number("\r\nSID ",route.sid,8);
            number("  SMMU ",route.base,16);
            number("  flags ",route.flags,8);
            number("  model ",route.model,2);
        }''')
    # The same controller's transfer buffer, before any PassThru call. No
    # device transaction is submitted while this diagnostic mapping exists.
    anchor='    err=identify05(n,b);'
    dma=one(dma,'static const char *observe05(',r'''static int transfer06(EFI_PCI_IO_PROTOCOL *io,UINT8 *b) {
    volatile UINT8 *dst=b;
    for (unsigned k=0;k<PAGE;++k) dst[k]=0;
    number("Transfer page host-hi ",(UINTN)b>>32,2);
    for (unsigned k=0;k<2;++k) {
        UINTN size=PAGE;
        EFI_PHYSICAL_ADDRESS addr=0;
        VOID *cookie=NULL;
        stage05=8+k;
        EFI_STATUS status=io->Map(io,k ? EfiPciIoOperationBusMasterWrite : EfiPciIoOperationBusMasterRead,
                                  b,&size,&addr,&cookie);
        if (status!=EFI_SUCCESS) {
            number("  unavailable ",status,4);
            continue;
        }
        number(k ? "  W-hi " : "  R-hi ",addr>>32,2);
        say(size!=PAGE ? " SHORT" : (addr==(UINTN)b ? " SAME" : " OTHER"));
        last_status=io->Unmap(io,cookie);
        if (last_status!=EFI_SUCCESS) {
            keep06=1;
            return 0;
        }
    }
    say("\r\n");
    return 1;
}

static const char *observe05(''')
    dma=one(dma,'err=common05(io) ? NULL : "PCI COMMON BUFFER";',
            'err=common05(io) ? NULL : "PCI COMMON BUFFER";\n'
            '        if (!err && !transfer06(io,b)) err="UNMAP TRANSFER";')
    app=one(app,'static UINT32 observed_start;','static UINT32 observed_start;\nstatic int keep06;')
    app=one(app,'if (bs->FreePages(pa,PAGES+4)', 'if (!keep06 && bs->FreePages(pa,PAGES+4)')
    require('n->Mode->Attributes&3' not in dma and anchor in dma and dma.count('n->PassThru(')==1,
            'unexpected protocol handling')
    return common|{'app05.c':app,'pci05.inc':pci,'iort06.h':iort,'transport06.inc':dma}


def manifest(work):
    inputs()
    folder=work/'overlay'
    image=(folder/PAYLOAD/DRIVER).read_bytes()
    p.probe.inspect(image)
    require(all((work/k).read_text()==v for k,v in sources().items()) and
            (folder/usb.ACTIVE).read_text()==menu() and b'SSD06 PASS' in image and
            b'PassThru READ' in image and b'NAME EXISTS' not in image,'wrong application')
    return {'scope':'PCI common buffer mapped then released. Firmware NVMe Identify x2 and Read x16.',
            'inputs':PINS|{'tools/denali_ssd_nvme.py':sha(Path(__file__))},'observed':HARDWARE,
            'files':{k:sha(folder/k) for k in sorted(FILES)},'prior_usb':live.USB,'prior_receipt':live.RAW,
            'manual_entries':[i['title'] for i in tomllib.loads(menu())['entry']],
            'internal_media_write':False,'pci_config_write':False,'xnu_storage':False,'disk_erase':False}


def build():
    inputs()
    work=Path(tempfile.mkdtemp(prefix='ssd-nvm-',dir=ROOT/'build'))
    print(work.name,flush=True)
    out=work/'overlay'/PAYLOAD
    out.mkdir(parents=True)
    for name,text in sources().items():
        (work/name).write_text(text)
    (work/'overlay'/usb.ACTIVE).write_text(menu())
    inc=p.check('edk2')/'MdePkg/Include'
    common=[p.CC,*p.probe.CROSS,'-isystem',inc,'-isystem',inc/'AArch64','-fshort-wchar',
            '-I',work,'-I',ROOT/'probe','-DTRIAL_CREATE=0']
    for src,obj in [(ROOT/'probe/pci_identity.c','identity.obj'), (work/'app05.c','app.obj')]:
        subprocess.run([*common,src,'-o',obj],cwd=work,check=True,timeout=30)
    subprocess.run([p.efi.LLD/'lld-link',*p.probe.LINK[:-3],'/base:0x140000000','/out:'+str(out/DRIVER),
                    'identity.obj','app.obj'],cwd=work,check=True,timeout=30)
    store(work/'verified.json',manifest(work))
    print(sha(work/'verified.json'),sha(out/DRIVER),flush=True)


if __name__=='__main__':
    os.umask(0o077)
    build()
