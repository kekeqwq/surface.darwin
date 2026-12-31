"""Measure single-CPU matching and parallel worker markers in a Surface photograph.
Do not infer a total ordering or guess a bit from the title, stage or CRC.
"""
import argparse
import binascii
import hashlib
import json
import os
import struct
import subprocess
import tempfile
from bisect import bisect_right
from dataclasses import asdict
from pathlib import Path
from statistics import median

import denali_frame_photo as frame
import denali_match_map as build
import denali_root_loop_photo as root
import denali_wire_photo as wire
from r0 import require
from sources import ROOT


def band_for(sample, width, height):
    # The orange bar can be washed out near a reflection. Select only by marker
    # geometry and hue separation, independently of byte values and parity.
    require(1800 <= width <= 8192 and 64 <= height <= 8192 and width*height <= 36000000, 'shape')
    starts = wire.patches(sample,width,height,'green')
    ends = wire.patches(sample,width,height,'purple')
    def edge(x,y):
        r,g,b = sample(x,y)
        if g>100 and abs(r-b)>80 and g-max(r,b)<45:
            return (255,160,35) if r>b else (0,200,255)
        return r,g,b
    candidates = [m for s in starts for e in ends if (m:=wire.strip(edge,width,height,s,e)) is not None]
    require(len(candidates)==1, 'ambiguous or incomplete band')
    return candidates[0]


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
    require(step in build.STEPS and words[2]>>24==255 and words[:2]==[0xd2bb0201,0],
            'not a matching-stage success header')
    return {'step':step, 'phase':phase, 'words':[f'{n:08x}' for n in words],
            'crc16': f'{words[2]&65535:04x}', 'meaning':build.STEPS[step]}


def point(band,shift,target):
    knots=[(138,*band.anchors[0])]
    for i,pair in enumerate(band.octets):
        for j,item in enumerate(pair):
            knots.append((frame.BITS[i*8+7*j],*item))
    knots.append((2778,*band.anchors[2]))
    j=max(0,min(len(knots)-2,bisect_right([x for x,_,_ in knots],target)-1))
    a,x,y=knots[j]
    b,u,v=knots[j+1]
    k=max(0,min(len(knots)-5,j-1))
    h,x0,y0=knots[k]
    l,x1,y1=knots[k+4]
    scale=(x1-x0)/(l-h)
    if target < knots[0][0] or target > knots[-1][0]:
        x,y,a=(x0,y0,h) if target < knots[0][0] else (x1,y1,l)
        return round(x+(target-a)*scale+shift),round(y+(target-a)*(y1-y0)/(l-h)+32*scale)
    return round(x+(u-x)*(target-a)/(b-a)+shift),round(y+(v-y)*(target-a)/(b-a)+32*scale)


def classify(rgb):
    r,g,b=rgb
    if min(g,b)>140 and min(g,b)-r>85 and abs(g-b)<65:
        return 'cyan'
    return root.classify(rgb)


def inspect(raw):
    sample=wire.bmp(raw)
    width,height=struct.unpack_from('<ii',raw,18)
    band=band_for(sample,width,abs(height))
    grid=frame.lower_grid(sample,band)
    older=frame.lower(sample,grid)
    require(older=={'lower_42_to_49':['white']*8,'lower_126_to_135':['green']*10,
                    'return_tiles':['cyan']*8,'extra_centers':['green']*2},'different predecessor markers')
    points,colors={},{}
    for n in range(138,151):
        k=28+32*(n-138) if n<=140 else 2572+32*(n-141)
        p=point(band,grid.shift,k)
        seen={classify(c) for c in wire.photo.window(sample,*p,3)}
        require(len(seen)==1,'unstable marker '+str(n))
        points[str(n)]=p
        color=seen.pop()
        expected='orange' if n in (139,145,147,150) else 'cyan' if n==148 else 'green'
        require(color in ('black',expected),'unexpected color at '+str(n))
        colors[str(n)]=color
    data=observation(sample,band)
    lit=[int(i) for i,c in colors.items() if c!='black']
    require(data['step'] in lit and 138 in lit and not (139 in lit and 140 in lit),'contradictory root or last step')
    for path in ((138,140,141,142,149,148,150),(138,140,143,144),(143,144,145),(143,144,146),(143,147)):
        actual=[n for n in path if n in lit]
        require(actual==list(path[:len(actual)]),'missing predecessor')
    require(len(set(lit)&{139,145,146,147,150})<=1, 'multiple terminal branches')
    return {'scope':'Image only. Verify title, printed S code and deployment separately.',
            'bitmap_sha256':hashlib.sha256(raw).hexdigest(),'shape':[width,abs(height)],
            'observation':data,'lit':lit,'colors':colors,'points':points,'older':older,'band':asdict(band)}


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
