"""Run original Denali driver instructions on guarded synthetic ordinary RAM in a diskless virt guest."""
import json
import os
import struct
import subprocess
import tempfile
from pathlib import Path

import denali_armcpu_gic_layout as layout
import denali_armcpu_gic_verify as previous
import denali_gic_survey_tcg as guest
import efi
from r0 import require, sha
from sources import ROOT

WRAPPER = ROOT/'probe/denali_armcpu_ram.S'
PRIOR = '86f42bbc9daaa7e155f7290f0ad61a2152bc4b96959983b8b5ede23eb5604455'
PINS = {WRAPPER: 'd8591b6921b482cea1c0a8cc0e1473169219770a0d770b2ab78258066130ceb0',
        efi.CLANG/'clang': 'd26040310fde4b87231ead73919d9f26c9c79f47dfc3d8ac1213286a5abe7d01',
        efi.LLD/'ld.lld': '19962494e9792f94fb145628277da786b5cc9586ee0961fa6d4014e60a271029',
        efi.LLVM/'llvm-objcopy': '27f1e87b31103262e6a456638a78107bc184a0d9b9f1e614f7194341b2133f04'}
TEXT, RAM = 0x40080000, 0x42000000
FUNC, TEST = TEXT+0x200, TEXT+0x400
SIZE = 64*guest.STRIDE
DONE, VERSIONS, PANEL = 0xb0000, 0x90000, 0xa0000
FIELD_TYPER = 0x016b001f
# Only the low byte of CTLR was seen on the board. The remaining bits in all lanes are synthetic.
LANES = ([(0x50, previous.TYPER), (0xd0, FIELD_TYPER), (0x03, FIELD_TYPER), (0x22, 0), (0x1234567b, 0xffffffff)]
         + [(0x40 | (n & 3), 0x32100000 | n) for n in range(32)] + [(0x80000003, FIELD_TYPER)])
INPUTS = [high | v for high in (0, 0xa53c7f00) for v in range(256)]
DIST_PC = (0, 8, 0x14, 0x28, 0x2c, 0x38, 0x4c, 0x50, 0x5c, 0x60, 0x88, 0x9c, 0xa0, 0xdc, 0xe0, 0x11c, 0x120)
TEST_PC = (8, 12, 0x14, 0x18, 0xa4)
PCS = [FUNC+i for i in DIST_PC]+[TEST+i for i in TEST_PC]


def qualify():
    qemu, _ = guest.firmware()
    require(os.geteuid() != 0 and sha(qemu) == guest.QEMU_SHA and sha(previous.EVIDENCE) == PRIOR and
            all(sha(p) == h for p, h in PINS.items()), 'expected pinned inputs, non-root')
    data = json.loads(previous.EVIDENCE.read_bytes())
    require(all(sha(ROOT/k) == h for k, h in data['inputs'].items()) and layout.verify() == data['static'],
            'static linkage drift')
    seen = json.loads(layout.IIDR.read_bytes())['observation']
    require((seen['GICD_CTLR_low8'], seen['GICD_TYPER_low16']) == (0xd0, FIELD_TYPER & 65535) and
            int(data['static']['field_typer_observed'], 16) == FIELD_TYPER, 'different historical inputs')
    images = []
    for tag, module in (('text_hint', layout.current), ('pre_match', layout.next_menu)):
        proof = data['static'][tag]
        start, size, pin = proof['symbols'][layout.DIST]
        require(size == 292 and pin == layout.DIST_SHA, 'body')
        for d in module.tcg.FIELDS:
            p = layout.layout.fileset(d)
            with p.open('rb') as f:
                f.seek(int(start, 16))
                code = f.read(size)
                f.seek(int(proof['version_load_kc'], 16)-8)
                decision = f.read(24)
            require(layout.digest(code) == pin and decision == bytes.fromhex(
                '08fd9f52 0800088b 080140b9 080d1c12 1fc10071 81040054'), 'wrong instruction slice')
            images.append((code, decision))
    require(len(images) == 4 and len(set(images)) == 1, 'different code')
    return qemu, images[0]


def initial():
    arena = bytearray(b'\xa5'*SIZE)
    for i, pair in enumerate(LANES):
        struct.pack_into('<II', arena, 4096*i, *pair)
        struct.pack_into('<Q', arena, 4096*i+0x4d8, RAM+4096*i)
    for i, value in enumerate(INPUTS):
        struct.pack_into('<I', arena, VERSIONS+8*i, value)
    return bytes(arena)


def stage(dest, snippets):
    code, decision = snippets
    require(layout.digest(code) == layout.DIST_SHA and len(code) == 292 and len(decision) == 24, 'body length')
    for name, blob in (('dist', code), ('version', decision), ('initial', initial())):
        with (dest/(name+'.bin')).open('xb') as out:
            out.write(blob)

    def execute(*args):
        subprocess.run(args, check=True, cwd=dest, timeout=15)
    execute(efi.CLANG/'clang', '-target', 'aarch64-none-elf', '-c', '-DLANES='+str(len(LANES)), WRAPPER, '-o', 'test.o')
    execute(efi.LLD/'ld.lld', '-m', 'aarch64elf', '-Ttext=0x40080000', '--section-start=.arena=0x42000000',
            '-e', '_start', 'test.o', '-o', 'survey.elf')
    execute(efi.LLVM/'llvm-objcopy', '-O', 'binary', '--only-section=.text', 'survey.elf', 'code.bin')
    execute(efi.LLVM/'llvm-objcopy', '-O', 'binary', '--only-section=.arena', 'survey.elf', 'arena.bin')
    image = (dest/'code.bin').read_bytes()
    require(sha(dest/'survey.elf') == '8bfe6bec85af8f0acb93cb6778d1f1060fafcf723202a25802fd505007128d38' and
            layout.digest(image) == '1ddadd2f67f09d61ca8c29dd6918bb72cb119653ba0ecc5218efbb01a54215bd' and
            len(image) == 0x4ac and image[512:512+292] == code and image[1024:1048] == decision and
            (dest/'arena.bin').read_bytes() == initial(), 'linked bytes differ')


def recipe(qemu):
    cmd = [qemu, '-machine', 'virt,gic-version=3', '-accel', 'tcg,one-insn-per-tb=on', '-cpu', 'cortex-a710',
           '-smp', '1', '-m', '128', '-nodefaults', '-nic', 'none', '-no-reboot', '-display', 'none',
           '-serial', 'none', '-monitor', 'none', '-qmp', 'stdio', '-S', '-kernel', 'survey.elf',
           '-icount', 'shift=10,align=off,sleep=on', '-d', 'cpu,nochain',
           '-dfilter', ','.join(f'{pc:#x}+4' for pc in PCS)]
    for event in previous.run.EVENTS:
        cmd.extend(['-trace', 'enable='+event])
    return cmd


def capture(dest, qemu, snippets):
    stage(dest, snippets)
    return guest.capture_guest(recipe(qemu), dest, lambda b: struct.unpack_from('<I', b, DONE)[0] == 0x6b31)


def create():
    os.umask(0o077)
    qemu, snippets = qualify()
    ledger = Path(tempfile.mkdtemp(prefix='armcpu-ram-', dir=ROOT/'build'))
    print(ledger.name, flush=True)
    for key in ('first', 'repeat'):
        d = ledger/key
        d.mkdir()
        with tempfile.TemporaryDirectory(dir=ledger) as scratch:
            p = Path(scratch)
            frame = capture(p, qemu, snippets)
            files = ('code.bin', 'survey.elf', 'initial.bin', 'frame.raw', 'qemu.log')
            rec = {'qemu': sha(qemu), 'args': recipe(qemu)[1:], 'sha256': {k: sha(p/k) for k in files}}
            require(frame == p/'frame.raw' and 0 < (p/'qemu.log').stat().st_size < 4 << 20, 'wrong guest outputs')
            for name in ('frame.raw', 'qemu.log'):
                (p/name).rename(d/name)
            with (d/'run.json').open('x') as out:
                json.dump(rec, out, indent=2)
                out.write('\n')
            print(key, sha(d/'run.json'), rec['sha256']['qemu.log'], flush=True)


if __name__ == '__main__':
    create()
