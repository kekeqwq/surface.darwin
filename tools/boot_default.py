"""Offline check of a narrow UEFI BootOrder contract for an eventual internal-ESP candidate.

This parser does not read or write EFI variables, parse a physical GPT, touch a filesystem,
create a Boot#### variable, or decide whether a platform actually followed its boot policy.
All records must independently come from an authorized read-only capture. The unit tests
use synthetic records exclusively.
"""
import re
import struct
from dataclasses import dataclass
from enum import Enum
from hashlib import sha256
from uuid import UUID

from r0 import require

LIMIT = 1 << 64
HEADER = struct.Struct('<IH')
PARTITION = struct.Struct('<BBHIQQ16sBB')
NODE = struct.Struct('<BBH')
END_ENTIRE = b'\x7f\xff\x04\x00'
BOOT_VAR = 7  # NV | BS | RT
BOOT_CURRENT_VAR = 6  # BS | RT; a volatile observation, not an authorization.
ESP = UUID('c12a7328-f81f-11d2-ba4b-00a0c93ec93b').bytes_le
PATH = re.compile(r'\\EFI(?:\\[A-Z0-9][A-Z0-9_-]{0,30}){1,3}\\[A-Z0-9][A-Z0-9_-]{0,30}\.EFI')


class BootNext(Enum):
    # A source must explicitly report absence, not a missing, unreadable or unknown capture.
    ABSENT = 'absent'


def guid(raw):
    return type(raw) is bytes and len(raw) == 16 and any(raw)


def pathname(path):
    require(type(path) is str and PATH.fullmatch(path), 'unsupported EFI file path')
    return path


def uefi_string(raw, limit):
    """Find the terminator on CHAR16 boundaries, not at the first two unaligned zero bytes."""
    for i in range(0, min(len(raw)-1, 2*limit+1), 2):
        if raw[i:i+2] == b'\0\0':
            require(i > 0, 'empty EFI string')
            value = raw[:i].decode('utf-16le', 'strict')
            require(all(c.isprintable() for c in value), 'non-printable EFI string')
            return value, i+2
    raise ValueError('unterminated or oversized EFI string')


@dataclass(frozen=True)
class Destination:
    guid: bytes  # GPT signature in EFI little-endian wire representation.
    number: int
    start: int  # LBAs, never byte offsets.
    size: int

    def check(self):
        require(guid(self.guid) and all(type(v) is int for v in (self.number, self.start, self.size)) and
                1 <= self.number <= 128 and 0 < self.start < LIMIT and 0 < self.size < LIMIT-self.start,
                'invalid GPT partition identity or geometry')


@dataclass(frozen=True)
class Option:
    destination: Destination
    filename: str


def option(raw):
    """Only an active regular boot, with exactly HD(GPT)+File+EndEntire and no load options.

    A valid but unsupported firmware form (e.g. a full PCI/NVMe path) is not evidence
    for this contract. There is no inferred removable-media or fallback behavior.
    """
    require(type(raw) is bytes and HEADER.size+PARTITION.size+NODE.size*2+4 <= len(raw) <= 1024, 'load option bounds')
    attributes, count = HEADER.unpack_from(raw)
    require(attributes == 1, 'require the active ordinary boot option, no extra flags')
    _, n = uefi_string(raw[HEADER.size:], 80)
    start = HEADER.size+n
    require(count == len(raw)-start and count >= PARTITION.size+2*NODE.size+4, 'device path length or optional data')
    media, kind, length, index, lba, size, identity, format_id, signature_type = PARTITION.unpack_from(raw, start)
    require((media, kind, length, format_id, signature_type) == (4, 1, PARTITION.size, 2, 2), 'not a short GPT HD node')
    destination = Destination(identity, index, lba, size)
    destination.check()
    pos = start+length
    media, kind, length = NODE.unpack_from(raw, pos)
    require((media, kind) == (4, 4) and length > NODE.size+2 and length % 2 == 0 and pos+length+4 == len(raw) and
            raw[-4:] == END_ENTIRE, 'expect one file node then end entire, no other instances')
    filename, consumed = uefi_string(raw[pos+NODE.size:pos+length], 128)
    require(consumed == length-NODE.size, 'trailing bytes in EFI file node')
    return Option(destination, pathname(filename))


@dataclass(frozen=True)
class Variable:
    attributes: int
    data: bytes


def var(value, attributes, lo, hi):
    require(type(value) is Variable and type(value.attributes) is int and value.attributes == attributes and
            type(value.data) is bytes and lo <= len(value.data) <= hi, 'wrong EFI variable attributes or size')
    return value.data


@dataclass(frozen=True)
class Partition:
    disk: bytes  # Independently verified opaque disk identity, not obtained from the HD file path.
    internal: bool
    type_guid: bytes
    logical_block: int
    capacity_blocks: int
    destination: Destination

    def check(self):
        require(guid(self.disk) and guid(self.type_guid) and type(self.internal) is bool and
                type(self.logical_block) is int and self.logical_block in (512, 4096) and
                type(self.capacity_blocks) is int and 0 < self.capacity_blocks < LIMIT//self.logical_block and
                type(self.destination) is Destination, 'bad partition inventory item')
        self.destination.check()
        require(self.destination.start+self.destination.size < self.capacity_blocks, 'partition ends outside disk or at backup header')


@dataclass(frozen=True)
class Selection:
    configured_first: bool
    boot_current_matches: bool | None
    cold_boot_proven: bool = False


def verify(order, next_boot, boot_current, options, inventory, target, filename, loader_bytes, expected_sha256):
    """Compare a captured preference and loader with a preapproved disk/ESP/file.

    A matching BootCurrent is corroboration only, including when BootNext has already
    been consumed. An actual cold boot without a menu/override requires separate evidence.
    """
    raw_order = var(order, BOOT_VAR, 2, 128)
    require(not len(raw_order) % 2 and next_boot is BootNext.ABSENT, 'malformed BootOrder or absent BootNext not verified')
    ids = tuple(i for (i,) in struct.iter_unpack('<H', raw_order))
    require(len(set(ids)) == len(ids) and type(options) is dict and set(options) == set(ids) and
            all(type(i) is int for i in options), 'duplicate or incomplete BootOrder snapshot')
    # Lower-priority options may be legitimate unsupported device paths; don't parse them as this candidate.
    for opaque in options.values():
        var(opaque, BOOT_VAR, 8, 4096)
    selected = option(options[ids[0]].data)
    require(type(target) is Partition and type(inventory) is tuple and 0 < len(inventory) <= 256 and
            all(type(p) is Partition for p in inventory), 'missing or unbounded media inventory')
    target.check()
    require(target.internal and target.type_guid == ESP and target.logical_block == 512 and
            selected == Option(target.destination, pathname(filename)), 'first entry is not the approved internal ESP file')
    known_disks, partition_keys, candidates = {}, set(), []
    for p in inventory:
        p.check()
        geometry = (p.internal, p.logical_block, p.capacity_blocks)
        require(known_disks.setdefault(p.disk, geometry) == geometry, 'contradictory inventory for one disk')
        key = (p.disk, p.destination.number)
        require(key not in partition_keys, 'duplicate partition identity in inventory')
        partition_keys.add(key)
        if p.destination.guid == selected.destination.guid:
            candidates.append(p)
    require(candidates == [target], 'HD signature resolves to wrong or ambiguous media')
    require(type(loader_bytes) is bytes and 0 < len(loader_bytes) <= 512 << 10 and type(expected_sha256) is str and
            re.fullmatch('[0-9a-f]{64}', expected_sha256) and sha256(loader_bytes).hexdigest() == expected_sha256,
            'wrong approved loader bytes')
    corroborates = None
    if boot_current is not None:
        now, = struct.unpack('<H', var(boot_current, BOOT_CURRENT_VAR, 2, 2))
        corroborates = now == ids[0]
    return Selection(True, corroborates)
