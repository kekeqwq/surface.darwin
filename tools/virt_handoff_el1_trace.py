"""Validate the ordered EL1 CPU and PCI stream, including the byte source of each UART sample."""
import hashlib
import re
import struct
from typing import NamedTuple

from r0 import require
from virt_handoff_el1_io import BASE, EDGE_LR, LIMIT, PC, index

BAR, CMD, SNAP = 0x1000c000, 0x3f028004, 0x400a1a18
RESET, OFF = 0x84000009, 0x84000008
VALID, BUSY = 0x44574d31, 0x44574d32
COLD = (0x51b36, 0, 0xff0000, 0, 0, 1, 12, 0, 0, 0, 0, 0x11001af4)
OPEN = (*COLD[:1], 2, *COLD[2:4], 0x1000d000, 1, BAR+12, *COLD[7:])
CLOSED = (OPEN[0], 0, *OPEN[2:])
DIGEST = bytes.fromhex('d3e79804c2321f69e039b19121a714bc94cbf2c7ca9a73878df0fadef2fc7c92')
HEADER = (VALID, 1, *struct.unpack('<8I', DIGEST))
NEXT = HEADER+tuple(x ^ 0xffffffff for x in HEADER)+(0,)*1004
ZERO = (0,)*1024
NAMES = {BASE+pc: name for name, pc in PC.items()}
HEX = rb'([0-9a-f]{16})'
REG = re.compile(HEX+b''.join((b'\n' if k % 3 == 2 else b' ')+f'X{k:02}='.encode()+HEX for k in range(31))+
                 b'  SP='+HEX+b'\nPSTATE='+HEX+rb' ([N-][Z-][C-][V-]) EL1h  BTYPE=([02])\n')


class Row(NamedTuple):
    name: str
    x: tuple
    sp: int


def parse(raw, duplicates):
    require(0 < len(raw) <= LIMIT and raw.startswith(b' PC=') and raw.endswith(b'\n'), 'invalid CPU envelope')
    previous = None
    for chunk in raw.split(b' PC=')[1:]:
        match = REG.match(chunk)
        require(match, 'incomplete registers or wrong EL')
        pc = int(match[1], 16)
        name = NAMES.get(pc)
        require(name, 'unknown CPU checkpoint')
        bus = chunk[match.end():]
        if chunk == previous:
            # Only an adjacent identical snapshot AFTER an indexed LDR, before the local copy.
            # Never fold a second bus event, HVC, boundary, return or changed register.
            require(name == 'loaded' and not bus, 'duplicate non-copy checkpoint')
            duplicates.append(int(match[10], 16))
            previous = None
            continue
        previous = chunk
        x = tuple(int(v, 16) for v in match.groups()[1:32])
        sp, psr = (int(v, 16) for v in match.groups()[32:34])
        btype = 2 if name == 'invoke' else 0
        flags = bytes(c if psr & (1 << (31-i)) else 45 for i, c in enumerate(b'NZCV'))
        require(psr & ~0xf0000000 == 0x3c5 | btype << 10 and match[35] == flags and int(match[36]) == btype and
                (sp == 0 if name == 'entry' else 0x43fffe00 <= sp <= 0x44000000 and sp % 16 == 0), 'EL1 frame or PSR')
        yield Row(name, x, sp)
        if bus:
            require(bus.endswith(b'\n'), 'truncated device event')
            yield from bus[:-1].split(b'\n')


def packet(tag, *fields):
    return tag+b''.join(b'%08x' % v for v in fields)+b'\n'


def fingerprint(words):
    return hashlib.sha256(struct.pack(f'<{len(words)}I', *words)).hexdigest()


class Audit:
    def __init__(self, raw):
        self.duplicates = []
        self.rows = iter(parse(raw, self.duplicates))
        self.uart = bytearray()
        self.samples = []
        self.psci = []
        self.edges = []
        self.writes = []
        self.payload = 0
        self.return_value = None
        self.publication = False
        self.boots = 0
        self.cpu_rows = 0
        self.reads = 0

    def cpu(self, name, lr=None, args=(), registers=None):
        r = next(self.rows, None)
        require(isinstance(r, Row) and r.name == name, 'wrong CPU/device order, expected '+name)
        require((lr is None or r.x[30] == BASE+lr) and r.x[:len(args)] == args and
                all(r.x[k] == v for k, v in (registers or {}).items()), 'wrong registers at '+name)
        self.cpu_rows += 1
        return r

    def pci(self, slot, value, *, write=False):
        if write:
            self.writes.append([slot*4, value])
        else:
            self.reads += 1
        expected = ('pci_cfg_write' if write else 'pci_cfg_read')+f' pci-testdev 00:05.0 @{slot*4:#x} '
        expected += ('<- ' if write else '-> ')+hex(value)
        require(next(self.rows, None) == expected.encode(), 'expected '+expected)

    def configuration(self, values):
        for i, v in enumerate(values):
            self.pci(i, v)

    def sample(self, lr, expected):
        entry = self.cpu('sample', lr)
        self.pci(1, 2)
        self.cpu('barrier', 0x1a8)
        previous_count = len(self.duplicates)
        data = []
        for i in range(1024):
            r = self.cpu('loaded', 0x1a8)
            require(r.x[8:11] == (4*i, BAR, SNAP) and r.sp == entry.sp-16 and r.x[29] == r.sp,
                    'wrong sample index, BAR, local destination or frame')
            data.append(r.x[11])
        self.cpu('barrier', 0x1d4, registers={8: 4096})
        require(len(self.duplicates)-previous_count <= 1, 'too many repeated checkpoints for one page')
        require(tuple(data) == expected, 'different 4096-byte PCI page')
        self.samples.append(fingerprint(data))
        return tuple(data)

    def boot(self, selector, generation):
        self.cpu('entry', args=(0,)*31)
        require(self.cpu('boot', 0x10).sp == 0x44000000, 'wrong EL1 stack')
        self.configuration(COLD)
        self.uart += packet(b'B', selector, *COLD)
        for i in (0, 1, 2, 11):
            self.pci(i, COLD[i])
        for i, word in ((4, OPEN[4]), (7, 0), (6, BAR)):
            self.pci(i, word, write=True)
        self.cpu('barrier', 0x61c)
        for i in (4, 6, 7):
            self.pci(i, OPEN[i])
        self.pci(1, 2, write=True)
        self.cpu('barrier', 0x660)
        page = self.sample(0x664, NEXT if generation else ZERO)
        self.cpu('generation', 0x674, (generation,), {19: selector})
        self.configuration(OPEN)
        self.uart += packet(b'R', generation, *OPEN, *page)
        self.boots += 1

    def check(self, lr, magic):
        self.cpu('check', lr, (magic,))
        self.cpu('barrier', 0x430, registers={19: magic})

    def hvc(self, fid):
        self.cpu('hvc' if fid == RESET else 'off', 0x8dc if fid == RESET else 0x7e4, (fid, 0, 0, 0))
        event = f'arm_psci_call PSCI Call x0={fid:#018x}'+''.join(f' x{i}={0:#018x}' for i in range(1, 4))+' cpuid=0x0'
        require(next(self.rows, None) == event.encode(), 'missing PSCI at HVC')
        self.psci.append(fid)

    def park(self, n, rejected=False):
        start = self.cpu('park', 0x774 if rejected else 0x180, (n,))
        end = self.cpu('wfi', 0x78, registers={19: n})
        require(end.sp == start.sp-32, 'wrong terminal park')
        self.uart += packet(b'P', n)

    def dispatch(self, n):
        self.cpu('busy', registers={22: BAR, 8: BUSY})
        self.check(0x6cc, BUSY)
        if n == 33:
            self.cpu('corrupt', registers={22: BAR, 8: 1})
            self.cpu('barrier', 0x738)
        self.cpu('action', 0x808)
        self.cpu('ready', 0x808, registers={8: int(n != 34)})
        if n == 34:
            return None
        self.cpu('dispatch', 0x860, (1, 1, 1, BASE+PC['invoke'], 0))
        self.cpu('invoke', 0x984, (RESET, 0))
        return self.cpu('finish', 0x8a0, (1,))

    def finish_return(self, entry, value):
        ret = self.cpu('ret', 0x8a0, (value,))
        require((entry.sp, entry.x[29]) == (ret.sp, ret.x[29]), 'FINISH caller frame')
        self.return_value = ret.x[0]

    def edge(self, n):
        self.cpu('edge', EDGE_LR[n], (n,))
        self.edges.append(n)

    def rejected(self, n, entry):
        if n == 33:
            self.edge(0)
            self.check(0x2b4, BUSY)
            self.finish_return(entry, 0)
        self.cpu('rejected', 0x73c, (0xffffffff,))
        page = self.sample(0x754, (BUSY,)+(0,)*1022+(int(n == 33),))
        self.configuration(OPEN)
        self.uart += packet(b'D', 2, *OPEN, *page)
        self.park(n, rejected=True)

    def step(self, n, entry):
        if n == 1:
            self.check(0x2b4, BUSY)
            self.pci(1, 2)
        elif 2 <= n <= 20:
            self.cpu('payload', registers={8: BAR, 9: NEXT[n-1], 21: n-1})
            self.payload += 1
        elif n == 21:
            self.check(0x360, BUSY)
        elif n == 22:
            self.cpu('barrier', 0x370)
        elif n == 23:
            self.cpu('valid', registers={8: BAR, 24: VALID})
        elif n == 24:
            self.check(0x398, VALID)
        elif n == 25:
            self.cpu('close', registers={23: CMD})
            self.pci(1, 0, write=True)
        elif n == 26:
            self.cpu('barrier', 0x3b4)
        elif n == 27:
            self.pci(1, 0)
            self.cpu('confirm', registers={8: 0, 23: CMD})
        elif n == 29:
            self.cpu('event', 0x40c, (3, 0, 1, 1))
            self.publication = True
        elif n == 30:
            self.finish_return(entry, 1)
        elif n == 31:
            self.cpu('wrapper', 0x8b4, (RESET,))
        self.edge(n)

    def publish(self, n, entry):
        end = min(n, 31)
        for k in range(end+1):
            self.step(k, entry)
            if k == 24:
                page = self.sample(0x104, NEXT)
        if end < 24:
            payload = NEXT[1:1+self.payload]
            page = self.sample(0x130, (VALID if end == 23 else BUSY, *payload, *ZERO[1+self.payload:]))
        config = OPEN if end <= 24 else CLOSED
        self.configuration(config)
        self.uart += packet(b'C', end, 2+int(end >= 28), min(end, 24), *config, *page)
        if n == 32:
            self.hvc(RESET)
        else:
            self.park(n)

    def inspect(self, case, uart):
        n = index(case)
        self.boot(n, 0)
        entry = self.dispatch(n)
        if n > 32:
            self.rejected(n, entry)
        else:
            self.publish(n, entry)
        sender_command = self.writes[-1][1]
        if case == 'reset':
            self.boot(n, 1)
            self.pci(1, 0, write=True)
            self.cpu('barrier', 0x77c)
            self.pci(1, 0)
            self.cpu('receiver', 0x7e4)
            self.hvc(OFF)
            require(next(self.rows, None) == b'qemu_system_shutdown_request reason=6', 'expected OFF')
            self.uart += b'O\n'
        require(next(self.rows, None) is None and self.uart == uart, 'extra events or UART disagrees with CPU/PCI')
        require(len(self.duplicates) <= len(self.samples), 'too many repeated copy checkpoints')
        return {'el1_entries': self.boots, 'cpu_rows': self.cpu_rows, 'duplicate_copy_offsets': self.duplicates,
                'last_edge': self.edges[-1] if self.edges else None, 'payload_stores': self.payload,
                'publication_event': self.publication, 'finish_called': entry is not None, 'finish_w0': self.return_value,
                'psci': self.psci, 'reads_config': self.reads, 'writes_config': self.writes,
                'sample_sha256': self.samples, 'last_sender_sample_at_edge': min(n, 24) if n <= 32 else None,
                'sender_command': sender_command,
                'sender_valid_page_observed': self.samples[1] == fingerprint(NEXT),
                'receiver_validated_page': self.boots == 2 and self.samples[2] == self.samples[1] == fingerprint(NEXT)}
