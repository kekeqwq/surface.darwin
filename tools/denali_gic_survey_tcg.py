"""Execute the GIC survey assembly on virt with emulated GIC addresses and boot_args."""
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import time

import denali_handoff_marker as marker
from denali_smp_virt import QEMU_SHA
import efi
from lease import firmware
from r0 import require, sha
from sources import ROOT

STRIDE = 11520
WHITE = 0xffffffff
BLUE = 0xff1828a0
GREEN = 0xff00ff00
RED = 0xffff0000
MAGENTA = 0xffff00ff


def decode(raw, fault=None):
    require(len(raw) == 64*STRIDE, 'frame size')
    def pixel(x, y):
        return struct.unpack_from('<I', raw, y*STRIDE+x*4)[0]
    require(all(pixel(x, y) == (WHITE if (x ^ y) & 8 == 0 else 0)
                for y in range(64) for x in range(64)), 'checkerboard mismatch')
    status = {'undefined': MAGENTA, 'data': RED, None: GREEN}[fault]
    require(all(pixel(x, y) == status for y in range(48, 64) for x in range(64, 80)), 'terminal status mismatch')
    values = []
    rows = {None: 3, 'data': 1, 'undefined': 0}[fault]
    for row, width in enumerate((32, 64, 64)):
        value = 0
        for bit in range(width):
            start, top = 64+4*bit, 16*row
            color = pixel(start, top)
            require(color in ((BLUE, WHITE) if row < rows else (0,)) and
                    all(pixel(x, y) == color for y in range(top, top+16) for x in range(start, start+4)),
                    'survey stripe mismatch')
            value = (value << 1) | (color == WHITE)
        values.append(value)
    for y in range(64):
        limit = (192, 320, 320)[y//16] if y < rows*16 else 64 if y < 48 else 80
        require(not any(raw[y*STRIDE+4*limit:(y+1)*STRIDE]), 'write outside survey rectangle')
    return values


def link_fixture(dest, defines=()):
    def run(*argv):
        subprocess.run(argv, cwd=dest, check=True, timeout=20)
    run(efi.CLANG/'clang', '--target=aarch64-none-elf', '-c', *defines,
        ROOT/'probe/gic_survey_tcg_entry.S', '-o', 'entry.o')
    run(efi.LLVM/'llvm-objcopy', '--rename-section=.text=.survey', '--redefine-sym=_start=survey_entry',
        'marker.o', 'survey.o')
    run(efi.LLD/'ld.lld', '-m', 'aarch64elf', '-Ttext=0x40080000', '--section-start=.survey=0x40080200',
        '-e', '_start', 'entry.o', 'survey.o', '-o', 'survey.elf')


def capture_frame(qemu, dest, terminal, *, cpu='cortex-a710', smp='2,sockets=1,clusters=1,cores=2,threads=1',
                  trace=(), sample_pc=None, two_state=False):
    machine = 'virt,gic-version=3' + (',secure=on' if two_state else '')
    cmd = [qemu, '-machine', machine, '-accel', 'tcg', '-cpu', cpu,
           '-smp', smp, '-m', '128', '-nodefaults', '-nic', 'none',
           '-display', 'none', '-serial', 'none', '-monitor', 'none', '-qmp', 'stdio', '-S', '-kernel', 'survey.elf']
    for event in trace:
        cmd.extend(['-trace', f'enable={event}'])
    if sample_pc is not None:
        require(0x40080200 <= sample_pc < 0x40080800 and not sample_pc % 4 and smp == '1',
                'expected one CPU and a marker code checkpoint')
        # Collect registers at an existing TB boundary; never instrument the timed page.
        cmd.extend(['-icount', 'shift=5,align=off,sleep=on', '-d', 'cpu,nochain',
                    '-dfilter', f'{sample_pc:#x}+4'])
    return capture_guest(cmd, dest, terminal)


def capture_guest(cmd, dest, terminal, *, efi_pair=False, notify=False, efi_source=False):
    require(not (efi_pair and efi_source), 'choose one EFI guest')
    require(not notify or efi_pair, 'event trace requires the virt EFI pair fixture')
    # Use an already connected socket for QMP with a deadline on reads.
    local, remote = socket.socketpair()
    local.settimeout(5)
    with local, remote, (dest/'qemu.log').open('xb') as err:
        proc = subprocess.Popen(cmd, cwd=dest, stdin=remote, stdout=remote, stderr=err)
        def command(stream, name, **args):
            stream.write(json.dumps({'execute': name, 'arguments': args}).encode()+b'\n')
            while True:
                line = stream.readline()
                require(line, 'QMP disconnected')
                reply = json.loads(line)
                if 'event' not in reply:
                    require('return' in reply, reply)
                    return reply['return']
        try:
            with local.makefile('rwb', buffering=0) as stream:
                require('QMP' in json.loads(stream.readline()), 'missing QMP greeting')
                command(stream, 'qmp_capabilities')
                command(stream, 'cont')
                deadline = time.monotonic() + (30 if efi_pair or efi_source else 6)
                while True:
                    command(stream, 'pmemsave', val=0x42000000, size=64*STRIDE, filename='frame.raw')
                    raw = (dest/'frame.raw').read_bytes()
                    if terminal(raw):
                        command(stream, 'stop')
                        command(stream, 'pmemsave', val=0x42000000, size=64*STRIDE, filename='frame.raw')
                        if efi_pair or efi_source:
                            command(stream, 'pmemsave', val=0x41004000, size=4096, filename='loaded.macho')
                            command(stream, 'pmemsave', val=0x41007000, size=64,
                                    filename='attempt.bin' if efi_source else 'pair.bin')
                        if notify:
                            command(stream, 'pmemsave', val=0x41007040, size=800, filename='notify.bin')
                        break
                    require(time.monotonic() < deadline, 'marker did not reach a terminal tile')
                    time.sleep(.05)
                command(stream, 'quit')
            require(proc.wait(timeout=5) == 0, 'unexpected QEMU exit')
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
    return dest/'frame.raw'


def capture(qemu, dest, fault):
    dest.mkdir()
    marker.assemble(dest, gic=True, tcg=True, fault=fault)
    link_fixture(dest)
    frame = capture_frame(qemu, dest, lambda raw: struct.unpack_from('<I', raw, 48*STRIDE+64*4)[0] in (GREEN, RED, MAGENTA))
    values = decode(frame.read_bytes(), fault)
    return {'elf_sha256': sha(dest/'survey.elf'), 'frame_sha256': sha(frame), 'values': [hex(v) for v in values]}


def main():
    qemu, _ = firmware()
    require(os.geteuid() != 0 and sha(qemu) == QEMU_SHA, 'non-root and pinned QEMU required')
    os.umask(0o077)
    work = Path(tempfile.mkdtemp(prefix='gic-survey-tcg-', dir=ROOT/'build'))
    print(work, flush=True)
    first, second = (capture(qemu, work/f'pass-{i}', None) for i in range(2))
    require(first == second and [int(v, 16) >> 32 for v in first['values'][1:]] == [0, 1] and
            int(first['values'][0], 16) & 31, 'unexpected virt GIC readout')
    abort = capture(qemu, work/'data-abort', 'data')
    require(abort['values'] == [first['values'][0], '0x0', '0x0'], 'data abort must retain only the first row')
    report = {'virt': first, 'data_abort': abort, 'undefined': capture(qemu, work/'undefined', 'undefined'),
              'field_runtime': False}
    (work/'verified.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
