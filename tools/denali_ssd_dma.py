"""Build one manual read-only Surface EFI application for the SSD04 successor."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import tomllib

import denali_ssd_file as base
import denali_ssd_xnu_live as live
from denali_ssd_file import p, PAYLOAD, store, one, usb
from r0 import require, sha
from sources import ROOT

HARDWARE='3aa31601d64bb0131e598aa791b852776239b4e6b76b744bc75706ef35369fbb'
SWITCH=usb.MenuSwitch('ssd-dma',168)
DRIVER='SsdDma.efi'
FILES={PAYLOAD+DRIVER,usb.ACTIVE}
TITLE='SSD05 - PCI DMA and NVMe read - UEFI'
PINS=base.PINS|{
    'probe/denali_ssd_dma.inc':'49331e20139aa1bb5df6e42132ca09914f68919eeb794acca8a4725928d7c893',
    'probe/denali_ssd_iort.h':'1864c3267ed60a354988fa7beb3a1df2a44e86887778c1a7e45ba533a6475a5a',
    'tools/denali_ssd_file.py':'4d8ad43b3609169df22646bfb132d9f0f04db80cd74365b9e46c589ae66f507e'}


def inputs():
    receipt=live.WORK/'usb-readback.json'
    require(os.geteuid() and sha(live.OUTPUT)==HARDWARE and sha(live.receipt.OUTPUT)==live.USB and
            sha(receipt)==live.RAW and all(sha(ROOT/k)==v for k,v in PINS.items()),'different build or evidence')
    before=json.loads(receipt.read_bytes())['read_only_remount_sha256']
    require(len(before)==SWITCH.prior_count and before[usb.ACTIVE]==sha(live.WORK/'overlay'/usb.ACTIVE) and
            set(before)&(FILES|{SWITCH.backup,SWITCH.pending})=={usb.ACTIVE}, 'unrelated menu')
    require(json.loads(live.OUTPUT.read_bytes())['frame']['observation']['words']==
            ['d30c1133','00460001','ff9fd76b'],'other controller state')
    return before


def menu():
    old=(live.WORK/'overlay'/usb.ACTIVE).read_text()
    entry=f'''[[entry]]
id = "ssd-dma"
title = "{TITLE}"
type = "efi"
path = "Payloads/{DRIVER}"
confirm = "Check PCI mappings and read the internal test file with NVMe. Continue?"

'''
    text=old.replace('[[entry]]',entry+'[[entry]]',1)
    doc=tomllib.loads(text)
    cmd=doc['entry'].pop(0)
    require(doc==tomllib.loads(old) and doc['boot']=={'timeout':-1,'default':'cpu-features'} and
            cmd['path']=='Payloads/'+DRIVER and cmd['type']=='efi' and 'SsdNew.efi' not in text,
            'unintended entry')
    return text


def sources():
    app=base.program(False)
    app=one(app,'SSD 03   UEFI / VERIFY ONLY / NO WRITES','SSD 05   PCI DMA / NVMe  READ ONLY')
    app=one(app,'SSD03 STOP','SSD05 STOP')
    app=one(app,'SSD03 READ PASS   65536 bytes and EOF match','SSD05 PASS   UEFI NVMe   NO WRITES')
    trial=(ROOT/'probe/denali_ssd_file.inc').read_text()
    trial=one(trial,'if (locate_trial(&fat,&start)) {','if (locate_trial(&fat,&start)) {\n'
              '                    observed_start=2048U+start;')
    pci=(ROOT/'probe/denali_ssd_pci.inc').read_text()
    pci=one(pci,'static EFI_SYSTEM_TABLE *machine;','#include "denali_ssd_iort.h"\nstatic EFI_SYSTEM_TABLE *machine;')
    pci=one(pci,'    unsigned seen=0, count6=0;',r'''    struct route05 route={0};
    int rc=read_iort05(map,x,length,&route);
    say("IORT ");
    if (rc==4) {
        number("RC6 CCA ",route.coherent,1);
        number("  bits ",route.bits,2);
        number("  maps ",route.maps,3);
        number("  RID0100 -> type ",route.destination,2);
    } else say(rc==3 ? "RC6 no matching RID" : rc==2 ? "no RC6" :
               rc==1 ? "not listed" : "unknown");
    say("\r\n");
    unsigned seen=0, count6=0;''')
    app=one(app,'#include "denali_ssd_file.inc"\n#include "denali_ssd_pci.inc"',
            'static UINT32 observed_start;\n#include "file05.inc"\n#include "pci05.inc"\n'
            '#include "denali_ssd_dma.inc"')
    anchor='if (!error) error = file_trial(target,io,(UINT8 *)(UINTN)pa,id);'
    app=one(app,anchor,anchor+'\n                if (!error) error = observe05(target,(UINT8 *)(UINTN)pa);')
    app=one(app,'say("SSD05 STOP   ");','number("SSD05 STOP ",stage05,2); number("  SC ",last_completion,4); say("  ");')
    return {'ssd_trial.h':base.header('DNA4C75E.BIN','75b22f11','af746724'),
            'app05.c':app,'pci05.inc':pci,'file05.inc':trial}


def manifest(work):
    inputs()
    folder=work/'overlay'
    image=(folder/PAYLOAD/DRIVER).read_bytes()
    p.probe.inspect(image)
    require(all((work/k).read_text()==v for k,v in sources().items()) and
            (folder/usb.ACTIVE).read_text()==menu() and b'SSD05 PASS' in image and
            b'PassThru READ' in image and b'NAME EXISTS' not in image,'wrong application')
    return {'scope':'PCI common buffer mapped then released. Firmware NVMe Identify x2 and Read x16.',
            'inputs':PINS|{'tools/denali_ssd_dma.py':sha(Path(__file__))},'observed':HARDWARE,
            'files':{k:sha(folder/k) for k in sorted(FILES)},'prior_usb':live.USB,'prior_receipt':live.RAW,
            'manual_entries':[i['title'] for i in tomllib.loads(menu())['entry']],
            'internal_media_write':False,'pci_config_write':False,'xnu_storage':False,'disk_erase':False}


def build():
    inputs()
    work=Path(tempfile.mkdtemp(prefix='ssd-dma-',dir=ROOT/'build'))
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
