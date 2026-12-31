"""Measure D3 packets from the SSD04 field observer. No device access."""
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
    require(step in build.STEPS and words[2]>>24==255 and words[0]>>24==0xd3,
            'not an SSD04 register header')
    flags,detail=words[:2]
    obs={'step':step, 'phase':phase, 'words':[f'{n:08x}' for n in words],
         'crc16': f'{words[2]&65535:04x}', 'meaning':build.STEPS[step]}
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
    count=step-150 if step<=159 else STOP_COUNTS[step]+int(step==163 and data['words'][1]=='00000001')
    expected=['green','black','green']+['cyan']*min(8,count)+['black']*(8-min(8,count))
    expected+=['green' if count==9 else 'black','orange' if step>=160 else 'black']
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
