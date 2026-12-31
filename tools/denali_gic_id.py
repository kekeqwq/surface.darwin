"""Build and inspect the Denali read-only distributor ID marker. No target device I/O."""
import binascii
import hashlib
import re
import struct
import subprocess

import denali_handoff_marker as marker
import efi
from r0 import require, sha
from sources import ROOT

SOURCE = ROOT/'probe'
PINS = {'denali_handoff_marker.S': 'e85544a9b6f6609ce6f5d292d02774ce06bcd8eebe01a76fbc61bcf3c803ea74',
        'tcg_handoff_pixels.inc': '7540302f421a21cd1da7ad362405e3d688900a0ccf7368e61200ba6af8a8aef4',
        'denali_gic_id.inc': '6ea54f6f2cf467ffa6a32f42fca2f1d400f61060d52ca6270b3622689d7ac4a7'}
FIELD = '98b02e3198aa6f75a2c7d364a988107972f1c64207fb92721382663b4c56a6b6'
VIRT = '6b9f31d67d947a9809b0128f14447f2146603ae17f12279a06706165ca305514'
LOADS = (0x1c8, 0x248, 0x2c8)
OFFSETS = (0xffe8, 0, 4)
ADDR = [0x17000000+off for off in OFFSETS]
NAMES = ('GICD_PIDR2', 'GICD_CTLR', 'GICD_TYPER')
START = (64, 96, 128)
STRIDE = 11520
ORANGE, CYAN, GREEN, VIOLET = 0xffff9000, 0xff00ceff, 0xff00ff00, 0xffeb00eb
RED, MAGENTA = 0xffff0000, 0xffff00ff


def packet(words):
    require(len(words) == 3 and all(type(v) is int and 0 <= v < 1 << 32 for v in words), 'three full register words')
    raw = struct.pack('>3I', *words)
    return raw+struct.pack('>H', binascii.crc_hqx(raw, 0xffff))


def unpack(upper, lower):
    require(len(upper) == len(lower) == 14 and all(a ^ b == 255 for a, b in zip(upper, lower, strict=True)),
            'missing byte or inconsistent complementary row')
    words = struct.unpack_from('>3I', upper)
    require(packet(words) == upper, 'wrong CRC16')
    version, control, typer = words
    return {'words': [f'{v:08x}' for v in words], 'crc16': upper[-2:].hex(),
            'arch_rev': (version >> 4) & 15, 'armcpu_version_condition': (version & 0xf0) == 0x30,
            'ctlr_bit31': control >> 31, 'typer_low5': typer & 31}


def left(index):
    require(0 <= index < 112, 'bad bit offset')
    return 216+20*index+16*(index//8)


def expected(words, *, fault=None, completed=3):
    """Model every byte of both readout bands, including gaps and unused framebuffer edges."""
    require((fault is None and completed == 3) or
            (fault in (RED, MAGENTA) and 0 <= completed <= 3) or
            (fault == 'affinity' and completed == 0), 'invalid terminal state')
    raw = bytearray(64*STRIDE)

    def rect(x, y, w, h, color):
        row = struct.pack('<I', color)*w
        for j in range(y, y+h):
            start = j*STRIDE+4*x
            raw[start:start+4*w] = row

    for y in range(0, 64, 8):
        for x in range(0, 64, 8):
            if (x ^ y) & 8 == 0:
                rect(x, y, 8, 8, 0xffffffff)
    if fault == 'affinity':
        return bytes(raw)
    for x in START[:completed]:
        rect(x, 0, 24, 28, GREEN)
    if completed < 3:
        rect(START[completed], 0, 24, 28, ORANGE)
    rect(64, 32, 88, 28, fault or GREEN)
    if fault is None:
        rect(176, 0, 24, 60, VIOLET)
        rect(2676, 0, 24, 60, GREEN)
        for i, value in enumerate(packet(words)):
            for bit in range(8):
                on = value & (128 >> bit)
                x = left(8*i+bit)
                rect(x, 0, 16, 28, CYAN if on else ORANGE)
                rect(x, 32, 16, 28, ORANGE if on else CYAN)
    return bytes(raw)


def read_frame(raw):
    require(len(raw) == 64*STRIDE, 'unexpected framebuffer size')

    def bank(y):
        values = []
        for group in range(14):
            byte = 0
            for j in range(8):
                x = 224+group*176+20*j
                word, = struct.unpack_from('<I', raw, y*STRIDE+4*x)
                require(word in (ORANGE, CYAN), 'unclassified bit')
                byte = (byte << 1) | (word == CYAN)
            values.append(byte)
        return bytes(values)

    result = unpack(bank(14), bank(46))
    require(raw == expected([int(v, 16) for v in result['words']]), 'frame outside the expected readout')
    return result


def digest(data):
    return hashlib.sha256(data).hexdigest()


def compare(field, virt):
    require(digest(field) == FIELD and digest(virt) == VIRT and len(virt) == len(field) == 4096,
            'mixed control and field pages')
    changes = [i-512 for i in range(0, 4096, 4) if field[i:i+4] != virt[i:i+4]]
    require(changes == [0x5c, 0x184, 0x508, 0x50c, 0x518, 0x51c], 'unexpected host/board delta')
    for page, addr, args, fb in ((field, 0x17000000, 0x880008000, 0xe4800000),
                                 (virt, 0x08000000, 0x41008000, 0x42000000)):
        data = page[512:]
        marker.check_vectors(data)
        require(struct.unpack_from('<I', data, 0x5c)[0] == (0xd2a0000b | (fb >> 16) << 5) and
                struct.unpack_from('<I', data, 0x184)[0] == (0xd2a0001c | (addr >> 16) << 5) and
                struct.unpack_from('<Q', data, 0x508)[0] == args and
                struct.unpack_from('<Q', data, 0x518)[0] == args-0x4000, 'wrong addresses')
    return [hex(n) for n in changes]


def inspect_asm(asm):
    ops = [(int(pc, 16), op, args.split('//')[0].strip().lower()) for pc, op, args in
           re.findall(r'^\s*([0-9a-f]+):[ \t]+([\w.]+)[ \t]*([^\n]*)', asm, re.MULTILINE) if int(pc, 16) < 0x504]
    require([pc for pc, op, args in ops] == list(range(0, 0x504, 4)), 'noncontiguous marker')
    require([(op, args) for _, op, args in ops if op.startswith('st')] ==
            [('str', 'w16, [x15], #0x4')]+[('str', 'w5, [x24], #0x4')]*12 and
            [(pc, op, args) for pc, op, args in ops if op.startswith('ld') and '[' in args and '[x0' not in args] ==
            list(zip(LOADS, ['ldr']*3, ['w6, [x27, #0xfe8]', 'w7, [x28]', 'w8, [x28, #0x4]'], strict=True)) and
            [a for _, op, a in ops if op == 'msr'] == ['daifset, #0xf', 'vbar_el1, x28', 'vbar_el1, x21'] and
            [a for _, op, a in ops if op == 'mrs'] ==
            ['x9, currentel', 'x9, sctlr_el1', 'x28, mpidr_el1', 'x21, vbar_el1', 'x28, esr_el1'] and
            not any(op in ('hvc', 'smc', 'svc', 'eret', 'br', 'ret', 'bl', 'blr') for _, op, _ in ops),
            'unexpected register, call or memory operation')
    require(ops[0x188//4][1:] == ('add', 'x27, x28, #0xf, lsl #12') and
            ops[-2][1] == 'wfe' and ops[-1][1:] == ('b', '0x4fc <failed>'), 'wrong address or stop')


def assemble(dest, *, tcg):
    require(type(tcg) is bool and all(sha(SOURCE/k) == v for k, v in PINS.items()), 'unreviewed marker input')
    dest.mkdir()
    common = (SOURCE/'denali_handoff_marker.S').read_text()
    require(common.count('#include "gic_survey.inc"') == 1, 'different wrapper')
    (dest/'marker.S').write_text(common.replace('"gic_survey.inc"', '"denali_gic_id.inc"'))
    flags = ['-DDENALI_GIC_MARKER=1'] + (['-DDENALI_GIC_TC=1'] if tcg else [])

    def run(*args):
        return subprocess.check_output(args, cwd=dest, timeout=30)

    run(efi.CLANG/'clang', '--target=aarch64-none-elf', '-c', '-I'+str(SOURCE), *flags, 'marker.S', '-o', 'marker.o')
    require(re.search(rb'Relocations \[\s*\]', run(efi.LLVM/'llvm-readobj', '--relocations', 'marker.o')),
            'not position-independent')
    run(efi.LLVM/'llvm-objcopy', '-O', 'binary', '--only-section=.text', 'marker.o', 'marker.text')
    data = (dest/'marker.text').read_bytes()
    marker.check_vectors(data)
    page = marker.wrap(data)
    require(digest(page) == (VIRT if tcg else FIELD), 'wrong assembled variant')
    asm = run(efi.LLVM/'llvm-objdump', '-d', '--no-show-raw-insn', 'marker.o').decode()
    inspect_asm(asm)
    (dest/'disasm').write_text(asm)
    (dest/'marker.macho').write_bytes(page)
    return page
