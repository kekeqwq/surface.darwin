"""Check the Denali Type Cover adapters against IOHIDFamily from 26C91."""
import hashlib
import json
import mmap
import os
from pathlib import Path
import re
import struct
import subprocess
import sys

import bootstrap
import cover
import denali_26c91_gop as abi
import denali_26c91_panel as panel
from denali_protection_evidence import record
from r0 import require, sha
from sources import ROOT, check

FAMILY = 'com.apple.iokit.IOHIDFamily'
REF = abi.CACHE/'sheng/scripts/hid-device-26C5035r.json'
SOURCE = panel.BASE/'sp11-sam-hid'
STAGE = panel.OUT/'tree/build/sp11-stage2'
DEVICE = SOURCE/'SP11SamHidDevice.late.o'
CLASSES = ('SP11SamHidDevice','SP11SamTrackpadDevice')
REPORT = ROOT/'evidence/denali-26c91-cover.json'
OBJECTS = {
    DEVICE: 'b2fcdfbc125d29fe68a09f5b52aa2f9d0a1f24cbeabf48c10cfa8a10d552e32c',
    STAGE/'SP11SamBus.o': 'e689d4688c1cb14d076b3b59895e13adc17a8b3fa571dd42359f3faec8a61a5b',
    STAGE/'sam-frame.o': 'e9343a89bb801a2cc0b55c7f98593b85a6abba599707348a18d94f682afb9142',
    STAGE/'sam-hid-parse.o': '4440a23dae7316b2cc26c18c34c12b16828a0e665a8b533d4a8ff540f13edc84',
    STAGE/'sam-mt2.o': 'a5ca455b4a00c0bcdde8df5663f80e0c36c6ec7b9161fca22eb7c8777beea8b6',
}


def symbols():
    sys.path.insert(0, str(check('XnuPrelink')))
    from kc_image import Image
    require(abi.ipsw.sha(abi.BOARD) == abi.release.KC, 'different IOHIDFamily release')
    with abi.BOARD.open('rb') as f, abi.Reader(f.fileno(), 0, access=mmap.ACCESS_READ) as raw:
        image = Image(raw)
        def exports(name):
            owner = Image(raw, image.entries[name][1])
            return {k:v for v,names in owner.symbols().items() for k in names}
        hid = exports(FAMILY)
        kernel = exports('com.apple.kernel')
        fixups = image.fixups()
        start = hid['__ZTV11IOHIDDevice']+16
        table, addresses = [], set(hid.values())
        while (addr := start+8*len(table)) in fixups and fixups[addr][1] and addr not in addresses:
            table.append(fixups[addr])
        meta = hid['__ZN11IOHIDDevice9MetaClassC2Ev']
        size, = [(word>>5)&65535 for word, in struct.iter_unpack('<I', image.read(meta, 128))
                 if word & 0xffe0001f == 0x52800003]
        require(len(table) == 334 and size == 208 and image.base+abi.SLIDE == 0xfffffff007004000,
                'IOHIDDevice layout changed')
        return hid, table, kernel['___cxa_pure_virtual']


def qualify():
    require(sha(REF) == abi.gui.FIXTURES['hid-device'][1] and
            sha(SOURCE/'hid-addresses.S') == '5385bc72e8311f2fe55beb61c9ddc7588827d70db8966fd798253e8432801154'
            and all(sha(p)==h for p,h in OBJECTS.items()), 'adapter input changed')
    require('__mod_init_func' not in subprocess.check_output(['xcrun','otool','-l',DEVICE], text=True),
            'IOHIDDevice registration must follow family load')
    desc = cover.audit()
    require(desc['keyboard_slots']==22 and desc['pad_slots']==5 and not desc['pad_mode_features_84_85'],
            'different Surface descriptor')
    ref = json.loads(REF.read_bytes())
    exports, slots, pure = symbols()
    available, counts = {}, {}
    for cls in CLASSES:
        table = bootstrap.object_vtable(DEVICE, '__ZTV'+str(len(cls))+cls, len(slots))
        implemented = abstract = 0
        for i, ((sym,word),slot,decl) in enumerate(zip(table, slots, ref['slots'], strict=True)):
            require(word >> 48 == 0x8001 and ((word >> 32)&65535) == slot[3] == int(decl[1],16),
                    f'{cls} declaration {i}')
            own = sym.startswith((f'__ZN{len(cls)}{cls}',f'__ZNK{len(cls)}{cls}'))
            if slot[0] == pure:
                require(own, f'{cls} missing abstract method {i}')
                abstract += 1
            if own:
                implemented += 1
            else:
                available.setdefault(sym,set()).add(slot[0])
        require(abstract==1, 'unexpected IOHIDDevice abstract method count')
        counts[cls] = {'slots':len(slots), 'implemented':implemented, 'abstract_implemented':abstract}
    # Retain only the declared names from the prior build. Resolve every
    # function and data object against the actual 26C91 family.
    bindings = {}
    for key in re.findall(r'^\.set (\S+), ', (SOURCE/'hid-addresses.S').read_text(), re.MULTILINE):
        sym = key.removesuffix('.original')
        require(sym not in bindings, 'duplicate HID import')
        if sym in ref['bindings']:
            addr = exports[sym]
        else:
            addr, = available[sym]
        require(addr != pure and 0 < addr+abi.SLIDE < 1<<64, 'invalid HID import')
        bindings[sym] = addr+abi.SLIDE
    functions, values = bootstrap.usb_bindings(bindings)
    require(len(bindings)==71 and values.count('.original,')==69 and
            functions==(SOURCE/'hid-bindings.S').read_text(), 'incomplete HID imports')
    return functions, values, {
        'version':abi.release.VERSION, 'build':abi.release.BUILD, 'kernelcache_sha256':abi.release.KC,
        'family':FAMILY, 'class_bytes':208, 'classes':counts, 'functions':69, 'data_symbols':2,
        'address_source':'26C91', 'address_file_sha256':hashlib.sha256(values.encode()).hexdigest(),
        'cover_descriptor_record_sha256':sha(cover.EVIDENCE), 'declarations_sha256':sha(REF),
        'objects':{p.name:v for p,v in OBJECTS.items()}, 'tool_sha256':sha(Path(__file__)),
        'static_interface_check_only':True, 'live_input_read':False, 'recovery_input_observed':False,
    }


if __name__ == '__main__':
    os.umask(0o077)
    require(sys.argv[1:]==['--record'], 'only verify and record the adapter interface')
    record(REPORT, qualify()[2])
