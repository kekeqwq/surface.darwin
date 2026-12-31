"""Read the 80-column Surface Recovery panel, preserving unknown and mixed samples.

The D3 packet locates the display. Only label positions calibrate the text
grid. A character needs its exact 5 by 7 pattern at multiple thresholds.
Do not use the packet, prior pictures or the expected field values to repair
unreadable characters. A question mark requests a visual check.
"""
import argparse
import json
from pathlib import Path
import re
import struct

import denali_26c91_recovery_photo as packet
from r0 import require
from sources import ROOT

# Column offsets in ArmCpu.cpp, in units of 36 display pixels. Use the
# fixed labels only as geometric anchors. Decode the labels themselves too.
LABELS = {
    0: ((1,'S2'),(32,'IO'),(47,'IRQ'),(63,'INFO')),
    2: ((1,'APFS'),(9,'SEEN'),(24,'FOUND'),(39,'COUNT'),(56,'MEDIA')),
}
for row, labels in enumerate((
    'BASE DEFAULT NAMED FLAGS', 'LBA SECTORS FIRST SECOND',
    'GOP STAGE SURFACE DT', 'SAM PID1 PROBE PM', 'EXEC CALLS ROLES FRAMES',
    'SAMPLE SVC OTHER PID1', 'LAST REGION SPAWN SP', 'QUERY MIB NODE QUERIES',
    'PATH', 'COPY MATCH BLOCK BLOCKS', 'AES KAT INTERFACE REGISTER', 'SSD WHOLE BSD ACCESS',
),5):
    LABELS[row] = tuple(zip((1,19,37,55),labels.split()))
LABELS[17] = ((1,'DEFAULTS'),(19,'APPLE4'),(37,'IMAGE4'),(55,'AES'))
LABELS[18] = ((1,'A WAIT'),(19,'A BLOCK'),(37,'I WAIT'),(55,'I BLOCK'))


def alphabet():
    source = (ROOT/'probe/denali_26c91_progress.inc').read_text()
    table = source.split('font[][7]={',1)[1].split('};',1)[0]
    glyphs = [tuple(map(int,row.split(','))) for row in re.findall(r'\{([0-9,]+)\}',table)]
    font = dict(zip('0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ',glyphs,strict=True))
    font.update({'.':(0,)*6+(4,), '_':(0,)*6+(31,), '-':(0,0,0,14,0,0,0),' ':(0,)*7})
    return {label:bytes(int(bool(n & bit)) for n in rows for bit in (16,8,4,2,1))
            for label,rows in font.items()}


class Grid:
    def __init__(self, raw, anchors):
        packet.wire.bmp(raw)  # validate the original, uncompressed BGR buffer
        width, height, _, depth = struct.unpack_from('<iiHH',raw,18)
        self.width, self.height = width, abs(height)
        pitch = ((width*depth+31)//32)*4
        off = struct.unpack_from('<I',raw,10)[0]
        self.light = b''.join(raw[at+1:at+width*(depth//8):depth//8]
                              for y in range(abs(height))
                              for at in [off+pitch*(height-1-y if height>0 else y)])
        (self.left,self.top),(mid,cy),(self.right,bottom) = anchors
        self.a = ((self.right-self.left)*56/(mid-self.left)-110)/54
        require(abs(self.a)<.4, 'unreliable perspective')
        self.scale = (self.right-self.left)/2640
        self.slope = (bottom-self.top)/(self.right-self.left)
        self.bend = cy-self.top-self.slope*(mid-self.left)
        self.font = alphabet()
        self.letters = {shape:c for c,shape in self.font.items()}

    def center(self, col, row):
        # The color strip is centred on y=80, the text starts at y=128.
        t = (36*col+15-138)/2640
        denom = 1+self.a*(1-t)
        span = (self.right-self.left)*t/denom
        scale = self.scale*(1+self.a/2)/denom
        delta = (72+48*row)*scale
        y = self.top+span*self.slope+4*t*(1-t)*self.bend+delta
        return self.left+span-self.slope*delta, y, 6*scale

    def points(self,col,row):
        x,y,pitch = self.center(col,row)
        return [(round(x+(i-self.slope*j)*pitch),round(y+(j+self.slope*i)*pitch))
                for j in range(-3,4) for i in range(-2,3)]

    def align(self, col, row, text, dx, dy, reach):
        # Difference of mean green intensity on ink and background. The
        # two foreground colors of the status panel both have high green.
        bright, dark = [], []
        limit = round(reach*self.scale)
        stride = max(1,round(2*self.scale))
        margin = limit+stride
        for i,c in enumerate(text[:3]):
            for (x,y),ink in zip(self.points(col+i,row),self.font[c],strict=True):
                x, y = x+round(dx), y+round(dy)
                if not (margin<=x<self.width-margin and margin<=y<self.height-margin):
                    return None
                (bright if ink else dark).append(y*self.width+x)
        pixels = self.light
        def search(x0,y0,span,step):
            matches = []
            for v in range(y0-span,y0+span+1,step):
                for u in range(x0-span,x0+span+1,step):
                    k = self.width*v+u
                    score = (sum(pixels[q+k] for q in bright)/len(bright) -
                             sum(pixels[q+k] for q in dark)/len(dark))
                    matches.append((score,u,v))
            return sorted(matches,reverse=True)
        _,u,v = search(0,0,limit//stride*stride,stride)[0]
        choices = search(u,v,stride,1)
        peak = choices[0][0]
        if peak<60:
            return None
        good = [(i,j) for score,i,j in choices if score>=peak-7]
        return (col+min(2,len(text)-1)*.5,round(dx)+sum(i for i,_ in good)/len(good),
                round(dy)+sum(j for _,j in good)/len(good))

    def refine(self, col, row, dx, dy):
        # Lens distortion can move the grid by more than one stroke between
        # adjacent labels. Only exact glyphs with a clear inter-character
        # gap on both sides provide secondary calibration points.
        x,y,pitch = self.center(col,row)
        points = self.points(col,row)
        for i in (-3,3):
            for j in range(-3,4):
                points.append((round(x+(i-self.slope*j)*pitch),round(y+(j+self.slope*i)*pitch)))
        radius = round(pitch*1.6)
        indexes = []
        for u,v in points:
            u,v = u+round(dx),v+round(dy)
            if not (radius<=u<self.width-radius and radius<=v<self.height-radius):
                return None
            indexes.append(v*self.width+u)
        stride = max(1,round(pitch/4))
        offsets = range(-(radius//stride)*stride,radius+1,stride)
        matches = {}
        pixels = self.light
        for j in offsets:
            for i in offsets:
                k = j*self.width+i
                if any(pixels[k+q]>165 for q in indexes[35:]):
                    continue
                char = self.letters.get(bytes(pixels[k+q]>171 for q in indexes[:35]))
                if char and char not in ' .-_':
                    matches.setdefault(char,[]).append((i,j))
        if len(matches)!=1:
            return None
        good, = matches.values()
        if len(good)<2:
            return None
        return (col,round(dx)+sum(i for i,_ in good)/len(good),
                round(dy)+sum(j for _,j in good)/len(good))

    def letter(self, col, row, dx, dy):
        values = []
        for x,y in self.points(col,row):
            x,y = round(x+dx),round(y+dy)
            if not (1<=x<self.width-1 and 1<=y<self.height-1):
                return '?'
            p = y*self.width+x
            values.append(sorted(self.light[p+i] for i in (0,-1,1,-self.width,self.width))[2])
        if max(values)<155:
            return ' '
        mid = (max(values)+min(values))/2
        if max(values)-min(values)<66:
            return '?'
        chars = {self.letters.get(bytes(int(v>t) for v in values),'?') for t in (mid-6,mid+6)}
        return chars.pop() if len(chars)==1 else '?'


def shift(markers,x):
    """Interpolate a measured displacement along a row or between rows."""
    if len(markers)==1:
        return markers[0][1:]
    j = next((i for i in range(1,len(markers)) if markers[i][0]>=x),len(markers)-1)
    (a,u,v),(b,s,t) = markers[j-1:j+1]
    p = (x-a)/(b-a)
    return u+(s-u)*p,v+(t-v)*p


def lines(grid, rows):
    fits = {}
    for r,labels in LABELS.items():
        if r>=rows or len(labels)<2:
            continue
        found = []
        for col,label in labels:
            prior = [(i,*shift(m,col)) for i,m in fits.items()]
            dx,dy = shift(prior,r) if prior else (0,0)
            point = grid.align(col,r,label,dx,dy,20 if len(prior)<2 else 10)
            if point:
                found.append(point)
        if len(found)>=3:
            fits[r]=found
    require(len(fits)>=3 and 0 in fits, 'not enough panel labels')
    for r in range(rows):
        line = []
        rough = [shift([(i,*shift(m,c)) for i,m in fits.items()],r) for c in range(80)]
        local = [point for c,(dx,dy) in enumerate(rough)
                 if (point:=grid.refine(c,r,dx,dy)) is not None]
        for c,(dx,dy) in enumerate(rough):
            if local and local[0][0]<=c<=local[-1][0]:
                dx,dy = shift(local,c)
            line.append(grid.letter(c,r,dx,dy))
        yield ''.join(line).rstrip()


def read(path,rows,local=False,cropped_phase=False,glare=False):
    raw, digest = packet.bitmap(path)
    status = packet.read(raw,isolate=True,local=local,cropped_phase=cropped_phase,glare=glare)
    grid = Grid(raw,status['anchors'])
    return {'source_sha256':digest,'packet':status,'text':list(lines(grid,rows))}


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    parser.add_argument('photo',type=Path)
    parser.add_argument('--rows',type=int,choices=range(6,20),default=17)
    parser.add_argument('--local',action='store_true')
    parser.add_argument('--cropped-phase',action='store_true')
    parser.add_argument('--glare',action='store_true')
    args = parser.parse_args()
    print(json.dumps(read(args.photo,args.rows,args.local,args.cropped_phase,args.glare),indent=2))
