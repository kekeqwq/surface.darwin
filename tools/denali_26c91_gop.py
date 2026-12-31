"""Qualify the Surface GOP driver's existing declarations for 26C91.

Resolve the concrete interfaces from this release only. The older header is a
contract to check against, never a source of addresses. No hardware access.
"""
import ast
import hashlib
import json
import mmap
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import zipfile

import bootstrap
import denali_26c91 as release
import denali_26c91_ipsw as ipsw
import gui
from denali_protection_evidence import record
from r0 import require, sha, CACHE, CORE
from sources import ROOT, check

FAMILY = 'com.apple.iokit.IOMobileGraphicsFamily'
LEGACY = 'IOMobileFramebufferLegacy'
VM_DRIVER = 'com.apple.driver.AppleParavirtGPUIOGPUFamily'
VM_NAME = 'kernelcache.release.vma2'
VM_MEMBER = 'a1b9c65ffc6276afb9e2a46237edebdfa1c99bf26ab0a24f7f66620dbe850c4780e009ada5a43c3a9c282b5b44f421b1'
VM_RAW = '3fb991bc96a0dfd1bdf03cd4314505abb3d6c89d19609490e7b7727379e1e847'
VM = ipsw.WORK/'vma-display.kc'
BOARD = release.BASE/'kernelcache.decompressed'
REF = CACHE/'sheng/scripts/legacy-display-26C5035r.json'
DECLS = CACHE/'sheng/scripts/gen-board-abi.py'
SLIDE = 0x1f000000000
REPORT = ROOT/'evidence/denali-26c91-gop.json'


def vm_input():
    if not VM.exists():
        sys.path.insert(0, str(CORE/'scripts'))
        from unixnu.ipsw import im4p_payload
        with zipfile.ZipFile(ipsw.DISK) as z:
            require(z.namelist().count(VM_NAME) == 1 and z.getinfo(VM_NAME).file_size == 23325952 and
                    hashlib.sha256(z.read('BuildManifest.plist')).hexdigest() == release.PLIST,
                    'wrong restore archive')
            component = z.read(VM_NAME)
        require(hashlib.sha384(component).hexdigest() == VM_MEMBER, 'different Apple VMA2 kernel')
        with tempfile.TemporaryDirectory(dir=ipsw.WORK) as d:
            packed, raw = Path(d)/'component', Path(d)/'collection'
            packed.write_bytes(im4p_payload(component))
            subprocess.run(['/usr/bin/compression_tool', '-decode', '-a', 'lzfse',
                            '-i', packed, '-o', raw], check=True, timeout=120)
            with raw.open('rb') as f:
                head = f.read(512)
                begin, length = 0, raw.stat().st_size
                if head[:4] == b'\xca\xfe\xba\xbe':
                    count, = struct.unpack_from('>I', head, 4)
                    require(0 < count <= 24, 'unexpected fat header')
                    (_, _, begin, length, _), = (row for row in struct.iter_unpack('>5I', head[8:8+20*count])
                                                 if row[0] == 0x0100000c)
                require(length == 82149376 and begin+length <= raw.stat().st_size, 'unexpected VMA2 size')
                f.seek(begin)
                blob = f.read(length)
                require(hashlib.sha256(blob).hexdigest() == VM_RAW, 'wrong VMA2 collection')
                with VM.open('xb') as dest:
                    dest.write(blob)
    require(ipsw.private(VM).st_size == 82149376 and ipsw.sha(VM) == VM_RAW, 'VMA2 input changed')
    return VM


class Reader(mmap.mmap):
    def index(self, *args):
        pos = self.find(*args)
        if pos < 0:
            raise ValueError('unterminated collection string')
        return pos


def getters():
    # Read the public declarations as data only, without executing a build script.
    require(sha(DECLS) == '5d6fab41ac4737ca5f4138238c289164545c111fbb6a1d9b0380e77304ea05ac', 'ABI generator')
    module = ast.parse(DECLS.read_text())
    names = {'entry': FAMILY}
    for node in module.body:
        if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name):
            name = node.targets[0].id
            if name in ('IOAV_TIMING', 'IOAV_TIMING_COLORS', 'IOAV_COLOR'):
                names[name] = ast.literal_eval(node.value)
    func, = [n for n in module.body if isinstance(n, ast.FunctionDef) and n.name == 'legacy_fixture']
    mapping, = [n.value for n in func.body if isinstance(n, ast.Assign) and
                isinstance(n.targets[0], ast.Name) and n.targets[0].id == 'getters']
    def atom(obj):
        return names[obj.id] if isinstance(obj, ast.Name) else ast.literal_eval(obj)
    result = {atom(k): tuple(map(atom, v.elts)) for k, v in zip(mapping.keys, mapping.values, strict=True)}
    require(len(result) == 16 and {v[0] for v in result.values()} == {
        FAMILY, 'com.apple.iokit.IOSurface', 'com.apple.iokit.IOAVFamily'}, 'wrong display imports')
    return result


def symbols(path, *, virtual):
    from kc_image import Image
    with path.open('rb') as f, Reader(f.fileno(), 0, access=mmap.ACCESS_READ) as raw:
        image = Image(raw)
        fixups = image.fixups()
        def entries(name):
            sub = Image(raw, image.entries[name][1])
            return {k: v for v, names in sub.symbols().items() for k in names}
        mobile = entries(FAMILY)
        def slots(table, cls):
            start = table[f'__ZTV{len(cls)}{cls}'] + 16
            addresses = set(table.values())
            rows = []
            while (addr := start + 8*len(rows)) in fixups and fixups[addr][1] and addr not in addresses:
                rows.append(fixups[addr])
            return rows
        meta = mobile['__ZN25IOMobileFramebufferLegacy9MetaClassC2Ev']
        instance, = [(v >> 5) & 65535 for v, in struct.iter_unpack('<I', image.read(meta, 128))
                     if v & 0xffe0001f == 0x52800003]
        base = slots(mobile, LEGACY)
        require(instance == 0x23a0 and len(base) == 483, 'new framebuffer layout')
        if virtual:
            concrete = slots(entries(VM_DRIVER), 'AppleParavirtDisplay')
            require(len(concrete) >= len(base), 'incomplete Apple display implementation')
            return base, concrete
        kernel = entries('com.apple.kernel')
        require(len(slots(kernel, 'IOService')) == 272 and
                image.base + SLIDE == 0xfffffff007004000, 'different service ABI or collection base')
        other = {FAMILY: mobile, 'com.apple.iokit.IOSurface': entries('com.apple.iokit.IOSurface'),
                 'com.apple.iokit.IOAVFamily': entries('com.apple.iokit.IOAVFamily')}
        imports = {k: other[owner][symbol] for k, (owner, symbol) in getters().items()}
        for suffix in ('C2EPK11OSMetaClass', 'D2Ev', '10gMetaClassE'):
            key = '__ZN25IOMobileFramebufferLegacy'+suffix
            imports[key] = mobile[key]
        imports['__ZTV25IOMobileFramebufferLegacy'] = mobile['__ZTV25IOMobileFramebufferLegacy']
        return base, kernel['___cxa_pure_virtual'], imports


def qualify(folder, obj):
    kit = check('XnuPrelink')
    sys.path.insert(0, str(kit))
    require(sha(REF) == gui.FIXTURES['legacy-display'][1] and ipsw.sha(BOARD) == release.KC, 'GOP inputs')
    ref = json.loads(REF.read_bytes())
    original = folder/'original-addresses.S'
    require(sha(original) == 'e811b474cefc0b1e40e5241794ffa74407ea74d9241e6a89459430bb6b00e398',
            'different list of required display symbols')
    vm, concrete = symbols(vm_input(), virtual=True)
    board, pure, exports = symbols(BOARD, virtual=False)
    require(exports.keys() == ref['bindings'].keys() and len(exports) == 20, 'changed display exports')
    vtable = bootstrap.object_vtable(obj, '__ZTV19NativeLegacyDisplay', 483)
    targets = {}
    own = abstract = 0
    for i, (a, b, old, item) in enumerate(zip(board, vm, ref['slots'], vtable, strict=True)):
        name, word = item
        require(a[1:] == b[1:], f'Apple declarations differ at {i}')
        implemented = name.startswith(('__ZN19NativeLegacyDisplay', '__ZNK19NativeLegacyDisplay'))
        require((a[0] == pure) == (old[0] == ref['pure_target']), f'new abstract method at {i}')
        if a[0] == pure:
            require(implemented, f'unimplemented abstract method {i}')
            abstract += 1
        declaration = concrete[i] if a[0] == pure else a
        require(int(old[1], 16) == declaration[3] == (word >> 32) & 0xffff and word >> 48 == 0x8001,
                f'GOP object declaration mismatch at {i}')
        if implemented:
            own += 1
        else:
            targets.setdefault(name, set()).add(a[0])
    require(abstract == 9, 'other abstract method count')
    bindings = {}
    # Only names are taken from the existing assembly. No address is copied.
    for key in re.findall(r'^\.set (\S+), ', original.read_text(), re.MULTILINE):
        name = key.removesuffix('.original')
        require(name not in bindings, 'duplicate GOP symbol')
        if name in exports:
            addr = exports[name]
        else:
            addr, = targets[name]
        require(addr != pure and 0 < addr+SLIDE < 1 << 64, 'bad original display target')
        bindings[name] = addr+SLIDE
    funcs, values = bootstrap.usb_bindings(bindings)
    require(len(bindings) == 214 and values.count('.original,') == 212 and
            funcs == (folder/'original-bindings.S').read_text(), 'display import set')
    return funcs, values, {
        'version': release.VERSION, 'build': release.BUILD, 'kernelcache_sha256': release.KC,
        'vma2_sha256': VM_RAW, 'apple_class': LEGACY, 'instance_bytes': 0x23a0,
        'slots': len(vtable), 'implemented': own, 'abstract_implemented': abstract,
        'functions': 212, 'data_symbols': 2, 'address_source': '26C91',
        'address_file_sha256': hashlib.sha256(values.encode()).hexdigest(),
        'reference_declarations_sha256': sha(REF), 'object_sha256': sha(obj),
        'tool_sha256': sha(Path(__file__)), 'service_start_observed': False,
        'windowserver_observed': False, 'surface_boot_observed': False}


if __name__ == '__main__':
    from denali_26c91_base import mount
    os.umask(0o077)
    require(sys.argv[1:] == ['--qualify'], 'only --qualify')
    folder = mount.board.field.TREE.parent/'gui'/gui.FOLDER
    obj = folder/'NativeLegacyDisplay.late.o'
    require(sha(obj) == '07fcfa2828a6acd6b815d66dc23bb6bff91ed91644e681e0e772b308221a6209', 'source object')
    record(REPORT, qualify(folder, obj)[2])
