"""A3: an in-memory contract for a *future* target. No files, devices, ioctl or real IDs."""
import struct
from dataclasses import dataclass
from zlib import crc32

U64 = (1 << 64) - 1
HEADER = struct.Struct('<8sIIIIQQQQ16sQIII')
ENTRY = struct.Struct('<16s16sQQQ72s')
COUNT = 128
TABLE = COUNT * ENTRY.size
APFS = bytes.fromhex('ef57347c0000aa11aa1100306543ecac')
ESP = bytes.fromhex('28732ac11ff8d211ba4b00a0c93ec93b')


class Refused(ValueError):
    pass


def need(condition, reason):
    if not condition:
        raise Refused(reason)


@dataclass(frozen=True)
class Geometry:
    device: str
    namespace: int
    block: int
    lbas: int
    guid: bytes


@dataclass(frozen=True)
class Part:
    number: int
    kind: bytes
    guid: bytes
    first: int
    last: int  # inclusive
    name: str
    attributes: int = 0


@dataclass(frozen=True)
class Plan:
    geometry: Geometry
    parts: tuple[Part, ...]
    target: Part


@dataclass(frozen=True)
class Snapshot:
    geometry: Geometry
    primary: bytes  # LBA 1 + entry array
    backup: bytes   # entry array + final LBA


def authorize(media, plan):
    """Deliberately narrow layout: paired GPT 1.0, 128x128, no unused-entry data."""
    g = media.geometry
    need(g == plan.geometry and g.device and g.namespace > 0 and len(g.guid) == 16 and any(g.guid), 'identity')
    b = g.block
    need(b in (512, 4096) and 4 + 2*TABLE//b <= g.lbas <= U64//b, 'geometry')
    end = g.lbas - 1
    low, high = 2 + TABLE//b, end - TABLE//b - 1
    need(len(media.primary) == len(media.backup) == b + TABLE, 'incomplete metadata')
    table = media.primary[b:]
    need(table == media.backup[:-b], 'entry disagreement')
    for hdr, me, other, start in [(media.primary[:b], 1, end, 2), (media.backup[-b:], end, 1, high+1)]:
        magic, rev, size, crc, reserved, *fields = HEADER.unpack_from(hdr)
        need((magic, rev, size, reserved) == (b'EFI PART', 0x10000, HEADER.size, 0), 'header format')
        need(not any(hdr[size:]) and crc32(hdr[:16] + bytes(4) + hdr[20:size]) == crc, 'header crc')
        need(fields == [me, other, low, high, g.guid, start, COUNT, ENTRY.size, crc32(table)], 'geometry or table crc')
    parts = []
    seen = {g.guid, bytes(16)}
    for i in range(COUNT):
        raw = table[i*ENTRY.size:(i+1)*ENTRY.size]
        if not any(raw):
            continue
        kind, guid, first, last, flags, raw_name = ENTRY.unpack(raw)
        need(any(kind) and guid not in seen and low <= first <= last <= high, 'invalid entry')
        seen.add(guid)
        try:
            name = raw_name.decode('utf-16le').rstrip('\0')
        except UnicodeDecodeError as exc:
            raise Refused('partition name') from exc
        need('\0' not in name and len(name.encode('utf-16le')) <= 70, 'partition name')
        need(all(last < p.first or p.last < first for p in parts), 'overlap')
        parts.append(Part(i+1, kind, guid, first, last, name, flags))
    p = plan.target
    need(tuple(parts) == plan.parts and p in parts, 'layout not approved')
    need(p.kind == APFS and p.name == 'userdata' and not p.attributes, 'not synthetic store')
    need(p.first*b % 4096 == (p.last+1)*b % 4096 == 0, 'unaligned target')
    return p


class Controller:
    """One outstanding write + flush + durable readback in a sparse, fake 4K store.

    Completion uncertainty invalidates the session; never replay. The root and
    deployment roles model separate authorizations, not boot-arg switches.
    """
    def __init__(self):
        self.epoch = self.sequence = 0
        self.stable = {}
        self.reset()

    def reset(self):
        self.epoch += 1
        self.owner = self.window = self.pending = None
        self.volatile = {}

    def claim(self, role, media, plan=None):
        need(self.owner is None and role in ('probe', 'root', 'deploy'), 'controller busy or unknown role')
        if role != 'probe':
            need(plan is not None, 'no approval')
            part = authorize(media, plan)
            b = media.geometry.block
            self.window = (part.first*b, (part.last+1)*b)
        self.owner = role

    def submit(self, role, offset, data):
        need(role == self.owner and self.window and not self.pending, 'not authorized or busy')
        lo, stop = self.window
        size = len(data)
        need(isinstance(data, bytes) and size and size % 4096 == offset % 4096 == 0, 'not whole 4K')
        need(lo <= offset < stop and size <= stop - offset, 'outside window')
        self.sequence += 1
        token = self.epoch, self.sequence
        self.pending = token, {offset+n: data[n:n+4096] for n in range(0, size, 4096)}
        return token

    def complete(self, token, *, count, flush=True, dropped=False):
        need(self.pending and self.pending[0] == token, 'unmatched completion')
        _, pages = self.pending
        if count != len(pages):
            self.reset()
            raise Refused('short or failed write')
        if not dropped:
            self.volatile.update(pages)
        if not flush:
            self.reset()
            raise Refused('flush failed; persistence unknown')
        self.stable.update(self.volatile)
        self.volatile.clear()
        if any(self.stable.get(k) != v for k, v in pages.items()):
            self.reset()
            raise Refused('false success')
        self.pending = None
