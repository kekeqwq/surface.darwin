"""Fixed QEMU transport for the standalone handoff experiment. No block device, monitor or input stream."""
import json
import os
import selectors
import shutil
import struct
import subprocess
import time
import zlib

from r0 import require, sha
from sources import ROOT
from virt_detach_io import reserve
from virt_handoff_el1 import CASES, DEV, QEMU_SHA, apfs, index, private

BASE = 0x40080000
TEXT = 'e030ee0fbb5ae6f863883c626dd8fc55ba0b116327c974bc802f6835391df027'
NEUTRAL = 'eb8668abd0a7877397ad9679a7b8face50c882225c5067e40e5d0831635cfbf9'
PC = {'entry': 0, 'boot': 0x548, 'sample': 0x180, 'loaded': 0x1c0, 'generation': 0x674,
      'busy': 0x6c4, 'corrupt': 0x730, 'check': 0x41c, 'barrier': 0x540, 'action': 0x810,
      'ready': 0x834, 'dispatch': 0x8fc, 'invoke': 0x868, 'finish': 0x258, 'edge': 0xe8,
      'payload': 0x340, 'valid': 0x384, 'close': 0x3a8, 'confirm': 0x3c0, 'event': 0x254,
      'ret': 0x8a0, 'wrapper': 0x8c4, 'hvc': 0x8ec, 'after': 0x8f0, 'rejected': 0x73c,
      'park': 0x50, 'wfi': 0x78, 'receiver': 0x18, 'off': 0x2c}
EDGE_LR = (0x27c, 0x2d8, *(0x350 for _ in range(19)), 0x36c, 0x378, 0x38c, 0x3a4, 0x3b0, 0x3bc,
           0x3e8, 0x3f8, 0x414, 0x8ac, 0x8dc)
EVENTS = ('pci_cfg_read', 'pci_cfg_write', 'arm_psci_call', 'qemu_system_shutdown_request')
LIMIT = 4 << 20


def layout(elf, case):
    private(elf.parent)
    require(elf.resolve() == elf and elf.is_file() and elf.stat().st_nlink == 1 and elf.stat().st_size == 70416,
            'not a private EL1 executable')
    raw = elf.read_bytes()
    text = raw[0x10000:0x10998]
    require(apfs.hash_bytes(text) == TEXT and struct.unpack_from('<Q', raw, 24) == (BASE,) and
            raw[0x10998:0x1099c] == struct.pack('<I', index(case)) and
            apfs.hash_bytes(raw[:0x10998]+bytes(4)+raw[0x1099c:]) == NEUTRAL,
            'unexpected ELF or selector; only one read-only byte may vary')
    instructions = [v for v, in struct.iter_unpack('<I', text)]
    require(len(set(PC.values())) == len(PC) and len(EDGE_LR) == 32 and
            [4*n for n, op in enumerate(instructions) if op & 0xffe0001f == 0xd4000002] == [PC['off'], PC['hvc']],
            'unexpected HVC sites')
    for lr, key in [(pc, 'edge') for pc in set(EDGE_LR)]+[(0x8a0, 'finish'), (0x8b4, 'wrapper'), (0x40c, 'event')]:
        require(instructions[lr//4-1] == 0x94000000 | (((PC[key]-lr+4)//4) & 0x3ffffff), 'wrong branch to '+key)
    for key, opcode in {'busy': 0xb90002c8, 'corrupt': 0xb90ffec8, 'payload': 0xb8357909, 'valid': 0xb9000118,
                        'barrier': 0xd5033f9f, 'close': 0xb90002ff, 'ret': 0x340000a0, 'loaded': 0xb828694b,
                        'hvc': 0xd4000002, 'off': 0xd4000002, 'wfi': 0xd503207f}.items():
        require(instructions[PC[key]//4] == opcode, 'different observable instruction: '+key)
    require(text[0x1bc:0x1c0] == bytes.fromhex('2b6968b8') and text[0x3bc:0x3c0] == bytes.fromhex('e80240b9'),
            'wrong BAR or Command load')
    return apfs.hash_bytes(raw)


def command(case):
    require(case in CASES, 'unknown guest')
    argv = ['-machine', 'virt,gic-version=3,highmem=off', '-accel', 'tcg,one-insn-per-tb=on',
            '-cpu', 'cortex-a710,cntfrq=19200000', '-smp', '1', '-m', '128', '-nodefaults', '-nic', 'none',
            '-display', 'none', '-serial', 'stdio', '-monitor', 'none', '-kernel', 'fixture.elf', '-device', DEV,
            '-d', 'cpu,nochain', '-D', 'cpu.log', '-dfilter', ','.join(f'{BASE+i:#x}+4' for i in PC.values())]
    for event in EVENTS:
        argv.extend(['-trace', 'enable='+event])
    return argv+['-no-reboot']*(case == 'request_only')


def file(path, limit=LIMIT):
    private(path.parent)
    require(path.resolve() == path and path.is_file() and path.stat().st_uid == os.geteuid() and
            path.stat().st_nlink == 1 and path.stat().st_mode & 0o777 == 0o600 and path.stat().st_size <= limit,
            'invalid file: '+path.name)
    return path.read_bytes()


def unpack(z):
    reader = zlib.decompressobj()
    raw = reader.decompress(z, LIMIT+1)
    require(reader.eof and not reader.unused_data and not reader.unconsumed_tail and 0 < len(raw) <= LIMIT,
            'invalid, appended or too large trace')
    return raw


def capture(root, qemu, folder, case):
    reserve()
    private(root)
    private(folder)
    require(case in CASES and folder.parent == root and qemu.is_absolute() and sha(qemu) == QEMU_SHA, 'wrong launch')
    elf = folder/f'arm-{index(case):02}.elf'
    digest = layout(elf, case)
    d = root/case
    d.mkdir(mode=0o700)
    with (d/'fixture.elf').open('xb') as fp:
        fp.write(elf.read_bytes())
    require(layout(d/'fixture.elf', case) == digest, 'staged image differs')
    argv = command(case)
    halt = index(case) != 32
    marker = f'P{index(case):08x}\n'.encode()
    sent = False
    cpu = d/'cpu.log'
    with ((d/'uart.log').open('xb') as uart, (d/'stderr.log').open('xb') as err,
          subprocess.Popen([qemu, *argv], cwd=d, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=err) as vm,
          selectors.DefaultSelector() as watch):
        watch.register(vm.stdout, selectors.EVENT_READ)
        end = time.monotonic()+12
        stream = bytearray()
        try:
            while True:
                require(time.monotonic() < end and len(stream) <= 32768 and err.tell() <= 2048 and
                        shutil.disk_usage(ROOT).free > 12 << 30 and (not cpu.exists() or cpu.stat().st_size <= LIMIT),
                        'EL1 time, free space or capture budget exceeded')
                if not watch.select(0.25):
                    continue
                part = os.read(vm.stdout.fileno(), 32768)
                if not part:
                    break
                uart.write(part)
                stream.extend(part)
                if halt and stream.endswith(marker):
                    require(not sent and vm.poll() is None, 'unexpected termination')
                    vm.terminate()
                    sent = True
            require(vm.wait(timeout=5) == 0 and sent == halt, 'not the expected exit')
        finally:
            if vm.poll() is None:
                vm.kill()
                vm.wait(timeout=5)
    raw = file(cpu)
    data = zlib.compress(raw, 6)
    with (d/'cpu.zlib').open('xb') as fp:
        fp.write(data)
    require(unpack(file(d/'cpu.zlib')) == raw == file(cpu), 'lossless trace required')
    cpu.unlink()  # private scratch only; the entire original byte stream is in cpu.zlib
    record = {'argv': argv, 'qemu_pid': vm.pid, 'parent_pid': os.getpid(), 'exit': vm.returncode,
              'signal': 'SIGTERM' if sent else None, 'elf': digest, 'trace': apfs.hash_bytes(raw)}
    with (d/'run.json').open('x') as fp:
        json.dump(record, fp, sort_keys=True, indent=2)
    return d
