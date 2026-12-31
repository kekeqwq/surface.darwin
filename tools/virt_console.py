"""QEMU virt only: compile the existing XNU PL011 driver and describe its UART."""
import json
import struct
import sys
from pathlib import Path

from adt import decode
from bootstrap import OBJ
from denali_smp_xcall_tcg import BASE, checked_run, relink_one
from r0 import require, sha

PINS = {
    'c2/mach.development.bcm2837': BASE,
    'c2/link.filelist': 'c76f0645e4fb8be7e10c27face17fe95fc952bd48fb89a0c512e50f61f3a39a6',
    'c2/link.argv.json': '870d5f1e2a426ab3e70a36cefa38781523e1175a6d4ad4c85a0a2f60acd086ad',
    'tree/.cache/xnu-work/pexpert/arm/pe_serial.c': 'e603267e9b6948f8eedd59afb199d38a33621e44e91ba7a39f7aa42986cbd6b2',
    'tree/.cache/xnu-work/pexpert/pexpert/arm/pl011.h': '338c2b29dcdd02ca414332d865086144a2a7c41487396098b8226cd1d3268402',
    'tree/'+OBJ+'/pexpert/DEVELOPMENT/pe_serial.o.json': '6245ee96e0e8c4b9d171a560e105798f2c4f3afd76e4b04899f502965062b82d'
}


def compile_uart(out, dest):
    for path, digest in PINS.items():
        require(sha(out/path) == digest, 'C2 UART input drift: '+path)
    base = out/'tree'/OBJ/'pexpert/DEVELOPMENT/pe_serial.o'
    recipe = base.with_suffix('.o.json').read_text().strip().rstrip(',')
    cfg = json.loads(recipe.replace('/private/tmp/denali-xsn4s0os/out/', str(out)+'/'))
    args = cfg['arguments']
    require(Path(cfg['directory'])/cfg['output'] == base and args[2:5] == [cfg['file'], '-o', base.name]
            and Path(cfg['file']) == out/'tree/.cache/xnu-work/pexpert/arm/pe_serial.c', 'wrong serial unit')
    obj = dest/base.name
    args[4] = str(obj)
    checked_run([*args, '-DPL011_UART=1'], cfg['directory'], dest/'compile.log', 90)
    return base, obj


def build(out, work):
    dest = work/'c2'
    dest.mkdir()
    (work/'tree').symlink_to(out/'tree', target_is_directory=True)
    relink_one(out, work, *compile_uart(out, dest))


def add_uart(adt):
    """Use the same pinned ADT writer already loaded by c2.stage. No board inputs."""
    node = sys.modules['unixnu.phandle_candidate'].node
    tree = decode(adt)
    bus = tree['/arm-io']
    phandle = struct.pack('<I', 2)
    require(bus['ranges'] == struct.pack('<QQQ', 0, 0x8000000, 0x1000000)
            and [k for k in tree if k.startswith('/arm-io/')] == ['/arm-io/intc']
            and all(n.get('AAPL,phandle') != phandle for n in tree.values()), 'not the virt GIC-only ADT')
    gic = node('intc', list(tree['/arm-io/intc'].items())[1:])
    original = node('arm-io', list(bus.items())[1:], [gic])
    require(adt.count(original) == 1, 'noncanonical virt arm-io')
    uart = {'compatible': b'arm,pl011\0', 'AAPL,phandle': phandle, 'reg': struct.pack('<QQ', 0x1000000, 0x1000)}
    # PL011 at 0x09000000, polled by XNU. Do not attach an IRQ.
    changed = bus | {'ranges': struct.pack('<QQQ', 0, 0x8000000, 0x1001000)}
    new = node('arm-io', list(changed.items())[1:], [gic, node('uart', uart.items())])
    result = adt.replace(original, new)
    require(decode(result) == tree | {'/arm-io': changed, '/arm-io/uart': {'name': b'uart\0', **uart}},
            'unexpected change outside virt PL011')
    return result
