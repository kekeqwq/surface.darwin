"""Link the restart trace PCs to the actual ticket fileset and its data symbols."""
import json
import struct

import collection
import virt_reset_io as io
from r0 import require, sha
from virt_detach_io import BASE, WORK, branch, c2

LAYOUT = '95a1d996c0adea095da49c4cede1115efb20ed3688ac61ab1f9fab56e6115a5f'
CALLBACK_LR = 0x515b0ec
EVENT_LR = 0x52571d4
FIELDS = {'_denali_el0_scratch': (12, 8), '_native_ram_block_failures': (24, 8), '_cycle_ready': (48, 4)}


def load_x8(image, pc, width):
    """Decode only the three ADRP X8 + {ADD; LDR, LDR} sequences in cycle_action."""
    a, b, c = struct.unpack_from('<III', image, pc)
    require(width in (4, 8) and a & 0x9f00001f == 0x90000008, 'missing ADRP x8')
    imm = ((a >> 5 & 0x7ffff) << 2) | (a >> 29 & 3)
    page = (pc & ~4095) + (((imm ^ 0x100000)-0x100000) << 12)
    load = (0xf9400108 if width == 8 else 0xb9400108)
    mask = 0xffc003ff
    if b & mask == 0x91000108:
        require(c == load, 'wrong indirect gate field')
        return page+(b >> 10 & 4095)
    require(b & mask == load, 'wrong register or gate field width')
    return page+(b >> 10 & 4095)*width


def segment(buf, typ):
    entries = []
    for cmd, pos, size in collection.commands(buf, 0, typ):
        if cmd != 0x19:
            continue
        name, va, length, off, stored, _, prot, count = struct.unpack_from('<16s4Q3I', buf, pos+8)
        if name.rstrip(b'\0') == b'__DATA':
            require(va == BASE+off and size == 72+count*80 and prot == 3 and 0 < stored <= length and
                    off+stored <= len(buf), 'bad DATA segment')
            entries.append((va, length))
    entry, = entries
    return entry


def check(s):
    native = WORK/'virt-commit/mach.development.bcm2837'
    image = WORK/'virt-commit-fileset/kernel.macho'
    metadata = image.with_name('kernel.json')
    require(sha(metadata) == LAYOUT and sha(native) == io.base.PINS[str(native.relative_to(WORK))] and
            sha(image) == io.base.PINS[str(image.relative_to(WORK))], 'other kernel or segment map')
    img = image.read_bytes()
    old, span = segment(native.read_bytes(), 2)
    new, available = segment(img, 12)
    layout = json.loads(metadata.read_bytes())['statistics']['segment_layout']['__DATA']
    require(layout == {'old': hex(old), 'new': hex(new), 'size': hex(span)} and span <= available and
            new-old == 0x4b90000, 'wrong DATA relocation')
    symbols = c2.addresses(native, 0, tuple(FIELDS))
    offsets = {}
    for name, (pos, width) in FIELDS.items():
        off = load_x8(img, io.ACTION+pos, width)
        require(old <= symbols[name] <= old+span-width and symbols[name]+new-old == BASE+off,
                'wrong restart input: '+name)
        offsets[name] = off
    # PEHaltRestart tail-calls Internal, which makes the indirect platform
    # call and returns the result without overwriting W0 on this path.
    branch(img, s['_PEHaltRestart']-BASE+8, s['_PEHaltRestartInternal']-BASE, 5)
    branch(img, EVENT_LR-4, s[io.base.loss.t.EVENT]-BASE)
    require(img[CALLBACK_LR-4:CALLBACK_LR+44].hex() ==
            '10093fd70200001400008012fd7b44a9f44f43a9f65742a9f85f41a9ff430191ff0f5fd65f2403d5010080524dffff17',
            'changed PE callback or epilogue')
    a = io.ACTION
    require(img[a+0x14:a+0x18].hex() == 'a80000b5' and img[a+0x24:a+0x30].hex() == '680000b400008012c0035fd6'
            and img[a+0x38:a+0x4c].hex() == '1f0500718000005440ffff351f09007101ffff54', 'changed rejection branches')
    return {'data_delta': new-old, 'loaded_fields': offsets, 'gate_sites': io.POINTS,
            'callback_lr': CALLBACK_LR, 'ticket_event_lr': EVENT_LR}
