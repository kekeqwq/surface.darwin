"""Stream the 26C91 inputs once into an installer index. No duplicate images or device access."""
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile

import denali_26c91_windows as vroot
from denali_26c91_images import BASE,private
from denali_protection_evidence import record
from r0 import require,sha
from sources import ROOT

INDEX=BASE/'transfer-index'
PARTS=ROOT/'evidence/denali-26c91-transfer.json'
WINDOWS='6a4f4a686f544ffff3eb4c8f8c4accbe77a381775ba808fcb74ad64de0daf574'
CHUNK=2<<20
SUBDIR='DENALI91'
INDEX_NAME='CHUNKS.SHA'
TABLES={'OS':'OS.VRT','SystemOS':'SYS.VRT','App':'APP.VRT'}
LAYOUT='LAYOUT.BIN'
BUNDLE='POLICIES.BIN'


def objects():
    require(os.geteuid() and sha(vroot.EVIDENCE)==WINDOWS,'other VerifiedRoot inputs')
    report=json.loads(vroot.EVIDENCE.read_bytes())
    docs=vroot.inputs()
    pieces={}
    source={}
    end=0
    for row in report['windows']:
        name,off,size=row['name'],row['offset'],row['bytes']
        key=name.split('.')[0]
        require(key in docs and size>0 and size%4096==0 and off%1048576==0 and
                off>=max(end,1048576),'overlapping or unaligned storage windows')
        end=off+size
        if name in docs:
            path=BASE/vroot.IMAGES[name]
            parts=docs[name]['parts']
            require(docs[name]['sha256']==row['sha256'] and row['flags']==1,'wrong image')
        else:
            path=vroot.OUT/key/'hashes.bin'
            require(name==key+'.vroot' and row['flags']==3,'other window kind')
            parts=[{'name':TABLES[key],'offset':0,'bytes':size}]
        require(private(path).st_size==size,'wrong source size')
        cursor=0
        for item in parts:
            dest,at,n=item['name'],item['offset'],item['bytes']
            require(at==cursor and 0<n<=1<<30 and n%4096==0 and re.fullmatch('[A-Z0-9]{1,8}[.][A-Z]{3}',dest)
                    and dest not in pieces,'unexpected FAT32 part')
            pieces[dest]={'window':name,'offset':at,'length':n,'root_offset':off+at}
            source[dest]=path
            cursor+=n
        require(cursor==size,'incomplete source coverage')
    require(len(pieces)==21 and end<=report['logical_bytes'] and report['logical_bytes']==17507024896,
            'other layout')
    for name,n in ((LAYOUT,4096),(BUNDLE,1712)):
        source[name]=vroot.OUT/name
        require(private(source[name]).st_size==n,'wrong manifest size')
        pieces[name]={'window':name,'offset':0,'length':n,'root_offset':0 if name==LAYOUT else None}
    return report,pieces,source


def prepare():
    report,pieces,source=objects()
    require(not os.path.lexists(INDEX) and not os.path.lexists(PARTS),'index exists')
    expected={row['name']:row['sha256'] for row in report['windows']}
    expected.update({LAYOUT:report['layout_sha256'],BUNDLE:report['vrootb01_sha256']})
    by_window={k:hashlib.sha256() for k in expected}
    chunks=bytearray()
    for name,row in pieces.items():
        path=source[name]
        before=private(path)
        part=hashlib.sha256()
        row['chunk_start']=len(chunks)//32
        left=row['length']
        with path.open('rb') as f:
            f.seek(row['offset'])
            while left:
                n=min(left,CHUNK)
                block=f.read(n)
                require(len(block)==n,'short input')
                by_window[row['window']].update(block)
                part.update(block)
                chunks+=hashlib.sha256(block).digest()
                left-=n
        after=private(path)
        require(os.path.samestat(before,after) and before.st_mtime_ns==after.st_mtime_ns,'changed file')
        row['sha256']=part.hexdigest()
        row['chunks']=len(chunks)//32-row['chunk_start']
        print(name,row['length'],row['chunks'],flush=True)
    require({k:h.hexdigest() for k,h in by_window.items()}==expected,'window digest mismatch')
    index={'name':INDEX_NAME,'length':len(chunks),'sha256':hashlib.sha256(chunks).hexdigest()}
    require(not len(chunks)%32 and len(chunks)<512<<10,'index size')
    doc={'scope':'Pinned input to FAT32 copy and Surface installer. Actual files are private.',
         'version':'27.3.1','build':'26C91','windows_evidence_sha256':WINDOWS,
         'fat32_directory':SUBDIR,'chunk_bytes':CHUNK,'index':index,'files':pieces,
         'root_bytes':report['logical_bytes'],'usb_bytes':sum(row['length'] for row in pieces.values())+len(chunks),
         'private_key_included':False,'usb_copy':False,'surface_disk_written':False}
    folder=Path(tempfile.mkdtemp(dir=BASE,prefix='parts-'))
    with (folder/INDEX_NAME).open('xb') as f:
        f.write(chunks)
        f.flush()
        os.fsync(f.fileno())
    require(sha(folder/INDEX_NAME)==index['sha256'] and not os.path.lexists(INDEX),'index write')
    folder.rename(INDEX)
    record(PARTS,doc)


if __name__=='__main__':
    require(len(sys.argv)==1,'fixed inputs')
    os.umask(0o077)
    prepare()
