"""A3 synthetic metadata. Never opens a disk (not even a disk image)."""
import struct
import unittest
from dataclasses import replace
from uuid import UUID
from zlib import crc32

from disk_model import (
    APFS,
    COUNT,
    ENTRY,
    ESP,
    HEADER,
    TABLE,
    U64,
    Controller,
    Geometry,
    Part,
    Plan,
    Refused,
    Snapshot,
    authorize,
)


def guid(n):
    return UUID(int=n).bytes_le


def snapshot(g, parts):
    table = bytearray(TABLE)
    for p in parts:
        ENTRY.pack_into(table, ENTRY.size*(p.number-1), p.kind, p.guid, p.first, p.last,
                        p.attributes, p.name.encode('utf-16le'))
    b, end = g.block, g.lbas-1
    def header(me, other, start):
        hdr = bytearray(b)
        HEADER.pack_into(hdr, 0, b'EFI PART', 0x10000, 92, 0, 0, me, other, 2+TABLE//b,
                         end-TABLE//b-1, g.guid, start, COUNT, ENTRY.size, crc32(table))
        struct.pack_into('<I', hdr, 16, crc32(hdr[:92]))
        return bytes(hdr)
    return Snapshot(g, header(1, end, 2) + table, bytes(table) + header(end, 1, end-TABLE//b))


def denali():
    # Exact byte lengths/offsets, fictitious identities/types/names. No current partition is APFS.
    g = Geometry('fake:denali', 1, 512, 1024209543168//512, guid(888))
    parts = (Part(1, ESP, guid(1), 2048, 2048+932184064//512-1, 'ESP'),
             Part(2, guid(99), guid(2), 1822720, 1822720+1023275958272//512-1, 'encrypted'))
    return g, parts


def fixture(block=512):
    # Author-like control, not a recommendation for an installation layout.
    g = Geometry('fake:A', 1, block, 131072, guid(999))
    parts = tuple(Part(i, ESP if i == 1 else guid(100+i), guid(i), i*2048,
                       (i+1)*2048-1, 'other') for i in range(1, 6))
    target = Part(6, APFS, guid(6), 12288, 32767, 'userdata')
    parts += (target, Part(7, APFS, guid(7), 32768, 65535, 'userdata'))
    return Plan(g, parts, target)


def flip(blob, pos):
    copy = bytearray(blob)
    copy[pos] ^= 1
    return bytes(copy)


class Disk(unittest.TestCase):
    def setUp(self):
        self.plan = fixture()
        self.g, self.parts, self.target = self.plan.geometry, self.plan.parts, self.plan.target
        self.media = snapshot(self.g, self.parts)
        self.io = Controller()
        self.data = b'a' * 4096

    def test_current_geometry_never_writable(self):
        g, parts = denali()
        media = snapshot(g, parts)
        for role in ('root', 'deploy'):
            for candidate in (None, self.plan, *(Plan(g, parts, p) for p in parts)):
                with self.assertRaises(Refused):
                    self.io.claim(role, media, candidate)
        self.io.claim('probe', media)
        for part in parts:
            with self.assertRaises(Refused):
                self.io.submit('probe', part.first*512, self.data)
        self.assertEqual(self.io.stable, {})

    def test_identity_and_exact_layout(self):
        self.assertEqual(authorize(self.media, self.plan), self.target)
        for g in (replace(self.g, device='fake:same-model-other'), replace(self.g, namespace=2),
                  replace(self.g, block=4096), replace(self.g, guid=guid(998)), replace(self.g, lbas=131071)):
            with self.assertRaises(Refused):
                authorize(snapshot(g, self.parts), self.plan)
        for delta in [{'number': 5}, {'number': 7}, {'kind': ESP}, {'guid': guid(66)},
                      {'first': 12296}, {'name': 'userdata2'}, {'attributes': 1}]:
            changed = replace(self.target, **delta)
            parts = tuple(sorted([p for p in self.parts if p.number not in (6, changed.number)] + [changed],
                                 key=lambda p: p.number))
            with self.assertRaises(Refused):
                authorize(snapshot(self.g, parts), self.plan)

    def test_headers_and_table(self):
        p, q = self.media.primary, self.media.backup
        for a, b in [(p[:-1], q), (p, q[1:]), (flip(p, 16), q), (p, flip(q, -512+16)),
                     (p, flip(q, 8)), (flip(p, 512+48), flip(q, 48)), (p + b'x', q)]:
            with self.assertRaises(Refused):
                authorize(Snapshot(self.g, a, b), self.plan)
        # Valid CRC but a different backup layout must also fail.
        other = snapshot(self.g, self.parts[:-1])
        with self.assertRaisesRegex(Refused, 'disagreement'):
            authorize(replace(self.media, backup=other.backup), self.plan)

    def test_all_slots_and_alignment(self):
        for bad in (replace(self.target, kind=ESP), replace(self.target, first=12289),
                    replace(self.target, first=12280), replace(self.target, last=32766),
                    replace(self.target, last=self.g.lbas-1), replace(self.target, guid=guid(1))):
            parts = self.parts[:5] + (bad,)
            with self.assertRaises(Refused):
                authorize(snapshot(self.g, parts), Plan(self.g, parts, bad))
        # Even a CRC-valid approved table must not allow an overlap outside the first 16 records.
        parts = self.parts + tuple(Part(i, guid(50), guid(i), 65536+i*8, 65543+i*8, 'p') for i in range(8, 20))
        parts += (Part(128, guid(80), guid(128), self.target.last, self.target.last+1, 'bad'),)
        with self.assertRaisesRegex(Refused, 'overlap'):
            authorize(snapshot(self.g, parts), replace(self.plan, parts=parts))
        huge = replace(self.g, lbas=U64//512+1)
        with self.assertRaisesRegex(Refused, 'geometry'):
            authorize(snapshot(huge, self.parts), replace(self.plan, geometry=huge))

    def test_last_sector_and_neighbors(self):
        for b in (512, 4096):
            plan = fixture(b)
            io = Controller()
            io.claim('root', snapshot(plan.geometry, plan.parts), plan)
            lo, stop = plan.target.first*b, (plan.target.last+1)*b
            guards = {lo-4096: b'L'*4096, stop: b'R'*4096}
            io.stable.update(guards)
            for off, data in [(lo-4096, self.data), (lo, b''), (lo, b'x'), (lo+1, self.data),
                              (stop-4096, self.data*2), (stop, self.data), (U64-4095, self.data),
                              (1 << 64, self.data), (-4096, self.data)]:
                with self.assertRaises(Refused):
                    io.submit('root', off, data)
            for off in [lo, stop-4096]:
                ticket = io.submit('root', off, self.data)
                io.complete(ticket, count=1)
            io.reset()
            self.assertEqual(io.stable, {**guards, lo: self.data, stop-4096: self.data})

    def test_reset_timeout_late_duplicate(self):
        io = self.io
        io.claim('root', self.media, self.plan)
        for role in ('deploy', 'probe'):
            with self.assertRaises(Refused):
                io.claim(role, self.media, self.plan)
        off = self.target.first*512
        old = io.submit('root', off, self.data)
        io.reset()  # command timed out, do not replay
        with self.assertRaises(Refused):
            io.submit('root', off, self.data)
        other = replace(self.g, device='fake:replacement')
        with self.assertRaises(Refused):
            io.claim('root', snapshot(other, self.parts), self.plan)
        io.claim('deploy', self.media, self.plan)
        new = io.submit('deploy', off, self.data)
        with self.assertRaises(Refused):
            io.complete(old, count=1)
        self.assertEqual(io.stable, {})
        io.complete(new, count=1)
        with self.assertRaises(Refused):
            io.complete(new, count=1)

    def test_flush_short_and_false_success(self):
        for outcome in [{'count': 1}, {'count': 2, 'flush': False}, {'count': 2, 'dropped': True}]:
            self.io.claim('root', self.media, self.plan)
            token = self.io.submit('root', self.target.first*512, self.data*2)
            with self.assertRaises(Refused):
                self.io.complete(token, **outcome)
            self.assertIsNone(self.io.owner)
            self.assertIsNone(self.io.pending)
