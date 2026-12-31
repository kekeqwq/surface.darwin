"""Decode D3 progress, refusal and completion fields from SSD09. No device access."""
import argparse
import binascii
import hashlib
import json
import os
import struct
import subprocess
import tempfile
from dataclasses import asdict
from pathlib import Path
from statistics import median

import denali_ssd_xnu as build
from denali_match_map_photo import band_for, point, classify, wire, frame
from r0 import require
from sources import ROOT


NATIVE={
    176:'PCI, power, MSI and private pages',177:'reset firmware queues',178:'enable root bus mastering',
    179:'enable private queues',180:'Identify controller',181:'Identify NS1',
    182:'set one queue pair',183:'create I/O CQ',184:'create I/O SQ',185:'read protective MBR',
    186:'verify both GPT headers',187:'verify both GPT arrays',188:'matched GPT',
    189:'locate file and match mirrored FATs',190:'read original 64 KiB',191:'recheck first 4 KiB',
    192:'write test pattern and flush',193:'read test pattern',194:'restore original and flush',
    195:'read all original pages again',196:'notify shutdown',197:'disable and restore bridge',
    198:'completed write, restore, full readback, shutdown and bridge restoration',199:'stopped'}
REASONS=[
    'none','device, power, interrupts or clock','MMIO write translation','arena identity',
    'initial controller state or pending transactions','reset not complete','queue addresses',
    'bridge change','controller not ready','submission guard','admin command guard','NSID',
    'read bounds','write guard','flush guard','phase or CID','SQ or link changed',
    'timeout or CSTS','CQE identity or head','NVMe completion error','controller format',
    'NS1 geometry or read only','queue count','protective MBR','primary header','backup header',
    'partition boundaries','extra partition','backup table','GPT CRC','FAT BPB','cluster size',
    'data offset','cluster count','root chain','directory entry','first cluster','root FAT',
    'incomplete root chain','file extent','root overlap','file FAT','original data',
    'pre-write readiness','first page changed','test pattern mismatch','quiesce or completion']
STEPS=build.STEPS|NATIVE


def explain(step,flags,detail):
    progress=(flags>>16)&31
    stage=step if step!=199 else flags&255
    require(stage in NATIVE and stage!=199 and progress in (0,1,3,7,15,31),'impossible stage')
    expected=0 if stage<=190 else 1 if stage<=192 else 3 if stage==193 else 7 if stage==194 else 15 if stage==195 else 31
    # A failed shutdown reports the last operation before stop(), after
    # original() has already verified all 16 restored pages.
    if step==199 and stage==195 and ((flags>>8)&255)==46:
        expected=31
    require(expected==progress,'flags disagree with stage')
    info={'stage':stage,'operation':STEPS[stage],'progress_bits':progress,
          'original_file_verified':bool(progress&1),'trial_flush_completed':bool(progress&2),
          'trial_readback_verified':bool(progress&4),'restore_flush_completed':bool(progress&8),
          'full_restore_verified':bool(progress&16)}
    if step==199:
        reason=(flags>>8)&255
        require(0<reason<len(REASONS) and not flags&0x800000,'unexpected reason field')
        info.update(reason=reason,description=REASONS[reason],detail=f'{detail:08x}',
                    outstanding=bool(flags&0x200000),stop_failed=bool(flags&0x400000))
        if reason==17:
            info.update(csts=detail>>24,opcode=(detail>>16)&255,cid=detail&65535)
        if reason==19:
            info.update(cid=detail&65535,sc=(detail>>17)&255,sct=(detail>>25)&7,dnr=bool(detail>>31))
    else:
        require(not flags&0xe00000 and (detail==0xaf746724 if step==198 else not detail),'unexpected progress')
        info.update(completed_commands=flags&65535)
        if step==198:
            require((flags&65535)>=60,'not enough completions')
            info.update(bridge_restored=True,controller_stopped=True,table_crc32='af746724')
    return info


def observation(sample,band):
    words,phase=wire.row(sample,band.anchors,0)
    require(phase==15 and all(wire.row(sample,band.anchors,n)==(words,phase) for n in (2,4)), 'projection drift')
    for radius in (0,2,5):
        raw=bytearray()
        for (x,y),(u,v) in band.octets:
            byte=0
            for i in range(8):
                pix=wire.photo.window(sample,round(x+(u-x)*i/7),round(y+(v-y)*i/7),radius)
                d=median(b-r for r,_,b in pix)
                require(abs(d)>80 and median(g for _,g,_ in pix)>100,'insufficient chroma')
                byte |= int(d>0)<<i
            raw.append(byte)
        require(struct.unpack('<III',raw)==tuple(words) and
                binascii.crc_hqx(raw[:8]+raw[10:],65535)==int.from_bytes(raw[8:10],'little'), 'octets or CRC')
        require(all(g>140 and g-max(r,b)>55 for t in band.tags
                    for r,g,b in wire.photo.window(sample,*t,radius)), 'incomplete phase patches')
    step=(words[2]>>16)&255
    require(step in STEPS and words[2]>>24==255 and words[0]>>24==0xd3,
            'not a known D3 header')
    flags,detail=words[:2]
    obs={'step':step, 'phase':phase, 'words':[f'{n:08x}' for n in words],
         'crc16': f'{words[2]&65535:04x}', 'meaning':STEPS[step]}
    if step in NATIVE:
        obs['native']=explain(step,flags,detail)
    # Zero-valued fields before the corresponding loads carry no information.
    if step in (158,159):
        require((flags>>18)&1==detail&1 and (flags&0x12)==0x12 and ((flags>>16)&3)==0,
                'CC mismatch, missing memory decoding or unexpected power state')
        csts=(flags>>19)&31
        obs['stable_registers']={
            'root_command_low3':flags&7,'endpoint_command_low3':(flags>>3)&7,
            'root_bus_master':bool(flags&4),'endpoint_bus_master':bool(flags&32),
            'link_speed_code':(flags>>6)&15,'link_width':(flags>>10)&63,
            'power_state':(flags>>16)&3,'cc':f'{detail:08x}','cc_en':bool(detail&1),
            'csts_low5':csts,'ready':bool(csts&1),'fatal':bool(csts&2),
            'shutdown_status':(csts>>2)&3}
    return obs


# Number of illuminated progress tiles on each stop path in denali_ssd_xnu.inc.
# Link can fail at the first check or the second one, after the endpoint map.
STOP_COUNTS={160:1,161:2,162:2,163:3,164:3,165:4,166:4,167:4,168:5,169:5,
             170:5,171:6,172:6,173:7,174:7,175:7}


def inspect(raw):
    sample=wire.bmp(raw)
    width,height=struct.unpack_from('<ii',raw,18)
    band=band_for(sample,width,abs(height))
    grid=frame.lower_grid(sample,band)
    older=frame.lower(sample,grid)
    require(older=={'lower_42_to_49':['white']*8,'lower_126_to_135':['green']*10,
                    'return_tiles':['cyan']*8,'extra_centers':['green']*2},'different predecessor markers')
    data=observation(sample,band)
    step=data['step']
    count=9 if step>=176 else step-150 if step<=159 else STOP_COUNTS[step]+int(step==163 and data['words'][1]=='00000001')
    expected=['green','black','green']+['cyan']*min(8,count)+['black']*(8-min(8,count))
    expected+=['green' if count==9 else 'black','green' if step==198 else 'orange' if step>=160 else 'black']
    points,colors={},{}
    for i,n in enumerate([138,139,140,*range(151,161)]):
        k=28+32*(n-138) if n<=140 else 2572+32*(n-151)
        p=point(band,grid.shift,k)
        seen={classify(c) for c in wire.photo.window(sample,*p,3)}
        require(seen=={expected[i]},'unexpected tile '+str(n)+' '+str(seen))
        name='stop' if n==160 else str(n)
        points[name]=p
        colors[name]=seen.pop()
    return {'scope':'Image only. Verify title, printed S code and deployment separately.',
            'bitmap_sha256':hashlib.sha256(raw).hexdigest(),'shape':[width,abs(height)],
            'observation':data,'colors':colors,'points':points,'older':older,'band':asdict(band)}


def source(path):
    require(path.is_file() and not path.is_symlink() and path.stat().st_size <= 144<<20 and
            path.suffix.lower() in ('.heic','.jpeg','.jpg','.bmp'), 'one local photo only')
    data=path.read_bytes()
    if path.suffix.lower()=='.bmp':
        picture=data
    else:
        require(len(data)<32<<20,'unexpected photo size')
        with tempfile.TemporaryDirectory(dir=ROOT/'build') as temp:
            src=Path(temp)/('camera'+path.suffix)
            dst=Path(temp)/'photo.bmp'
            src.write_bytes(data)
            subprocess.run(['/usr/bin/sips','-s','format','bmp',src,'--out',dst],check=True,
                           timeout=30,stdout=subprocess.DEVNULL)
            require(dst.stat().st_size<=144<<20,'large bitmap')
            picture=dst.read_bytes()
    return inspect(picture)|{'source_sha256':hashlib.sha256(data).hexdigest()}


if __name__=='__main__':
    os.umask(0o077)
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    parser.add_argument('photo',type=Path)
    print(json.dumps(source(parser.parse_args().photo),indent=2))
