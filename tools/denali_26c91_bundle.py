"""SSD07. One manual EFI namespace reader and one independent 26C91 single-CPU observer."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import tomllib

import denali_26c91_driver as field
import denali_ssd_nvme as prev
import denali_ssd_nvme_live as live
from denali_ssd_file import p, PAYLOAD, store, one, usb
from r0 import require, sha
from sources import ROOT

HARDWARE='78b0d96596c2df178ef818a0499fed47db4ab4667fe08bad178e3192687ab81f'
SWITCH=usb.MenuSwitch('ssd-c91',172)
GEOMETRY='SsdNs7.efi'
FILES=field.FILES|{PAYLOAD+GEOMETRY,usb.ACTIVE}
HEADER='probe/denali_ssd_geometry.h'
PINS=prev.PINS|{'tools/denali_ssd_nvme.py':'a5571e796f4c713017d66f164c57b02af3491a0da9b441e6dc6818f30d91a3b6',
                'tools/denali_26c91_driver.py':'9c1faf70e50657c199cae4ee5f128d61b0505d5641ff873bff452bcf235187b4'}


def inputs():
    receipt=live.WORK/'usb-readback.json'
    require(os.geteuid() and sha(live.OUTPUT)==HARDWARE and sha(live.receipt.OUTPUT)==live.USB and
            sha(receipt)==live.RAW and all(sha(ROOT/k)==v for k,v in PINS.items()),'other build or evidence')
    before=json.loads(receipt.read_bytes())['read_only_remount_sha256']
    require(len(before)==SWITCH.prior_count and before[usb.ACTIVE]==sha(live.WORK/'overlay'/usb.ACTIVE) and
            set(before)&(FILES|{SWITCH.backup,SWITCH.pending})=={usb.ACTIVE},'other menu')
    seen=json.loads(live.OUTPUT.read_bytes())
    require(seen['first_lba']=='0x80080' and seen['protocol_commands_submitted_by_probe']==2 and
            seen['iort']['sid']=='00060100' and not seen['pass_thru_reads'],'other namespace result')
    return before


def menu():
    old=(live.WORK/'overlay'/usb.ACTIVE).read_text()
    text=old
    for was,now in (('SsdRegs.efi',field.DRIVER),('ssd-nvm','ssd-ns7'),(prev.TITLE,'SSD07a - NVMe NS1 and read 64 KiB'),
                    (prev.DRIVER,GEOMETRY),('id = "ssd-regs"','id = "ssd-c91"'),
                    (field.prior.TITLE,'SSD07b - macOS 27.3.1 (26C91) XNU - NVMe'),(field.prior.STEM,field.STEM)):
        text=one(text,was,now)
    doc=tomllib.loads(text)
    before=tomllib.loads(old)
    require(doc['entry'][2:]==before['entry'][2:] and doc['driver']==[{'path':'Payloads/'+field.DRIVER}] and
            doc['boot']=={'timeout':-1,'default':'cpu-features'} and doc['kits']=={'autoload':False} and
            [k['type'] for k in doc['entry']]==['efi','xnu','efi','efi','efi'] and
            [k['path'] for k in doc['entry'][:2]]==['Payloads/'+GEOMETRY,'Payloads/'+field.STEM] and
            doc['entry'][1]['args']=='window-auto=0' and all('confirm' in i for i in doc['entry'][:4]) and
            'SsdNew' not in text,'menu drift')
    return text


def sources():
    common=prev.sources()
    app=one(common['app05.c'],'SSD 06   PCI DMA / NVMe','SSD 07a  PCI DMA / NVMe')
    app=one(app,'No device writes, namespace commands','No device writes, namespace changes')
    app=one(app,'SSD06 STOP','SSD07a STOP')
    app=one(app,'SSD06 PASS','SSD07a PASS')
    app=one(app,'60 seconds','25 seconds')
    app=one(app,'i < 60;','i < 25;')
    app=one(app,'#include "transport06.inc"','#include "denali_ssd_geometry.h"\n#include "transport06.inc"')
    dma=common['transport06.inc']
    old=dma[dma.index('    UINT32 fmt='):dma.index('    for (unsigned k=0;k<16;++k)')]
    dma=one(dma,old,r'''    struct ns07 ns=geometry07(b);
    number("NSZE ",ns.size,16); number("  NCAP ",ns.capacity,16);
    number("  NSFEAT ",ns.features,2);
    number("\r\nNLBAF ",ns.nlbaf,2); number("  FLBAS ",ns.flbas,2);
    number("  DPS ",ns.dps,2); number("  IDX ",ns.index,2);
    number("  MS ",ns.ms,4); number("  DS ",ns.ds,2);
    say("\r\n");
    const char *error=valid07(&ns);
    if (error) return error;
    if (observed_start!=0x80080U || observed_start+128U>ns.size) return "EXTENT";
''')
    require(dma.count('n->PassThru(')==1 and dma.count('cmd.Cdw0.Opcode=')==2,'different commands')
    return common|{'app05.c':app,'transport06.inc':dma,'denali_ssd_geometry.h':(ROOT/HEADER).read_text()}


def reader(work):
    out=work/'overlay'/PAYLOAD
    for name,text in sources().items():
        with (work/name).open('x') as f:
            f.write(text)
    with (work/'overlay'/usb.ACTIVE).open('x') as f:
        f.write(menu())
    inc=p.check('edk2')/'MdePkg/Include'
    common=[p.CC,*p.probe.CROSS,'-isystem',inc,'-isystem',inc/'AArch64','-fshort-wchar',
            '-I',work,'-I',ROOT/'probe','-DTRIAL_CREATE=0']
    for src,obj in [(ROOT/'probe/pci_identity.c','identity.obj'), (work/'app05.c','app.obj')]:
        subprocess.run([*common,src,'-o',obj],cwd=work,check=True,timeout=30)
    subprocess.run([p.efi.LLD/'lld-link',*p.probe.LINK[:-3],'/base:0x140000000','/out:'+str(out/GEOMETRY),
                    'identity.obj','app.obj'],cwd=work,check=True,timeout=30)


def manifest(work):
    inputs()
    folder=work/'overlay'
    image=(folder/PAYLOAD/GEOMETRY).read_bytes()
    p.probe.inspect(image)
    require(all((work/k).read_text()==v for k,v in sources().items()) and
            (folder/usb.ACTIVE).read_text()==menu() and b'SSD07a PASS' in image and b'FLBAS' in image and
            b'PassThru READ' in image and b'NAME EXISTS' not in image,'wrong reader')
    files={k:sha(folder/k) for k in sorted(FILES)}
    text,code,blocks=field.field()
    efi=(folder/PAYLOAD/field.DRIVER).read_bytes()
    tree=(folder/PAYLOAD/(field.STEM+'.adt')).read_bytes()
    field.old.fixed_tree(tree)
    require(field.tcg.gic.input_tree(tree)==(0x17000000,0x10000,0x17080000,0x300000,0x40000) and
            (work/'DarwinBoot.c').read_text()==text and (work/field.gate.GATE.name).read_text()==field.marker() and
            len(tree)==11592 and files[PAYLOAD+field.STEM]==field.release.IMAGE and
            files[PAYLOAD+field.STEM+'.trustcache']==field.release.TRUST and code in efi and
            all(b in efi for b in blocks) and 'SSD07 26C91'.encode('utf-16le') in efi and
            files[PAYLOAD+field.DRIVER]==sha(work/field.DRIVER),'incorrect 26C91 packet')
    return {'scope':'SSD07a UEFI Identify and read. SSD07b 26C91 Surface S159 terminal registers.',
            'inputs':PINS|{'tools/denali_26c91_bundle.py':sha(Path(__file__)),HEADER:sha(ROOT/HEADER)},
            'observed':HARDWARE,'linked_evidence_sha256':field.PIN,'files':files,'prior_usb':live.USB,
            'prior_receipt':live.RAW,'manual_entries':[i['title'] for i in tomllib.loads(menu())['entry']],
            'loader_source_sha256':sha(work/'DarwinBoot.c'),'marker_sha256':sha(work/field.gate.GATE.name),
            'kernel_entry':hex(field.ENTRY),'pool':hex(field.POOL),'head_bytes':field.HEAD,
            'compared_functions':len(blocks),'hardware_execution':False,'disk_erase':False,
            'internal_media_write':False,'pci_config_write':False,'xnu_storage':False,'install_ready':False}


def finish(work):
    reader(work)
    store(work/'verified.json',manifest(work))
    print(sha(work/'verified.json'),flush=True)


if __name__=='__main__':
    os.umask(0o077)
    inputs()
    work=Path(tempfile.mkdtemp(prefix='ssd-c91-',dir=ROOT/'build'))
    print(work.name,flush=True)
    field.stage(work)
    finish(work)
