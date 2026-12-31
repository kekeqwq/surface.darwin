"""Inventory the path to a TimeSync clock in the EFI-selected 26C91 collection.

Only inspect the network class interfaces and IOKit matching data. The presence
of a class does not establish that a service started or a clock was published.
"""
import json
import mmap
import plistlib
import struct
import sys

import denali_26c91_gop as abi
from denali_26c91_mount import PROFILE, ROOT, require, sha
from denali_protection_evidence import record
from sources import check

NETWORK = 'com.apple.iokit.IONetworkingFamily'
CLOCK = 'com.apple.iokit.IOTimeSyncFamily'
FIXTURE = abi.CACHE/'sheng/scripts/net-ether-26C5035r.json'
KERNEL = ROOT/'build/z12-kernel-kr56dnwo'/(PROFILE+'-fileset')/'kernel.macho'
USB = ROOT/'evidence/denali-26c91-z12-usb.json'
USB_SHA = 'a1b6fbbfd342e62155ea47e994bd1b36ecf87d2c5c229a862961664751779f85'
OUT = ROOT/'evidence/denali-26c91-z12-timesync.json'


def declarations(image):
    """Return 26C91 definitions by name. Discard all older addresses."""
    require(sha(FIXTURE) == abi.gui.FIXTURES['net-ether'][1], 'unexpected interface fixture')
    ref = json.loads(FIXTURE.read_bytes())
    module = type(image)(image.data, image.entries[NETWORK][1])
    exports = {name: addr for addr, names in module.symbols().items() for name in names}
    definitions = {name: exports[name] for name in ref['bindings']}
    require(len(set(definitions.values())) == len(definitions) == 493, 'network symbol set changed')
    fixups = image.fixups()
    symbols = set(exports.values())
    classes = {}
    for cls, prefix in (('IOEthernetController', ''), ('IOEthernetInterface', 'interface_')):
        name = str(len(cls)) + cls
        start = exports['__ZTV'+name] + 16
        slots = []
        while (addr := start+8*len(slots)) in fixups and fixups[addr][1] and addr not in symbols:
            slots.append(fixups[addr][3])
        # The constructor passes the instance size to OSMetaClass in W3.
        constructor = exports['__ZN'+name+'9MetaClassC2Ev']
        size, = [(word >> 5) & 65535 for word, in struct.iter_unpack('<I',image.read(constructor,128))
                 if word & 0xffe0001f == 0x52800003]
        require(size == int(ref[prefix+'instance_size'],16) and
                slots == [int(row[1],16) for row in ref[prefix+'slots']], 'interface changed: '+cls)
        classes[cls] = {'slots':len(slots), 'instance_bytes':size}
    return definitions, classes


def providers(image):
    section, = [s for s in image.sections if s['segment']=='__PRELINK_INFO' and s['name']=='__info']
    blob = image.read(section['va'],section['size']).rstrip(b'\0')
    rows = plistlib.loads(blob)['_PrelinkInfoDictionary']
    return {row['CFBundleIdentifier']:row.get('IOKitPersonalities',{}) for row in rows}


def inventory():
    require(sha(USB)==USB_SHA and abi.ipsw.sha(abi.BOARD)==abi.release.KC, 'unexpected build')
    selected = json.loads(USB.read_bytes())['files_sha256']['EFI/UniXNU/Payloads/Z12Kernel.macho']
    require(sha(KERNEL)==selected, 'kernel differs from Z12 readback')
    sys.path.insert(0,str(check('XnuPrelink')))
    from kc_image import Image
    with abi.BOARD.open('rb') as source, abi.Reader(source.fileno(),0,access=mmap.ACCESS_READ) as raw:
        original = Image(raw)
        definitions, classes = declarations(original)
        reference = providers(original)
    with KERNEL.open('rb') as source, abi.Reader(source.fileno(),0,access=mmap.ACCESS_READ) as raw:
        chosen = Image(raw)
        current = providers(chosen)
        require({CLOCK,NETWORK} <= chosen.entries.keys() and
                all(reference[k]==current[k] for k in (NETWORK,CLOCK)), 'different family matching data')
    matching = {}
    for family, label in ((NETWORK,'IONetworkStack'),(CLOCK,'IOTimeSyncRootService'),
                          (CLOCK,'IOTimeSyncClockManager')):
        personality = current[family][label]
        matching[label] = {k:personality[k] for k in ('IOProviderClass','IOResourceMatch') if k in personality}
    return {'build':'26C91','tag':'Z12','kind':'static network and time service inventory',
            'kernel_sha256':selected,'receipt_sha256':USB_SHA,'fixture_sha256':sha(FIXTURE),
            'network_symbols_resolved':len(definitions),'network_layout':classes,'matching':matching,
            'ethernet_personalities':sorted({row['IOClass'] for props in current.values()
                                            for row in props.values() if 'Ethernet' in row.get('IOClass','')}),
            'clock_publication_checked':False,'network_interface_enumerated':False,
            'limits':'A controller may be registered directly at run time. Only prelink metadata was inspected.'}


if __name__=='__main__':
    record(OUT,inventory())
