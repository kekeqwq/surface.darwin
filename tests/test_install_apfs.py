"""Four-role APSB inventory and explicit non-authorization controls."""
import struct
import sys
import unittest
from dataclasses import replace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import install_apfs as a
from test_apfs_checkpoint import SIZE, XID, P, obj, sample, seal, tweak

GROUP = b'G'*16
ROLES = (a.SYSTEM, a.DATA, a.PREBOOT, a.RECOVERY)


def build():
    pages = sample()
    for addr in (0, 4):
        ring = bytearray(pages[addr])
        struct.pack_into('<I4Q', ring, 180, 4, 103, 104, 105, 106)
        pages[addr] = seal(ring)
    omap = bytearray(pages[50])
    struct.pack_into('<Q', omap, 16, XID)
    struct.pack_into('<III', omap, 32, 1, 0, 0x40000002)
    struct.pack_into('<Q', omap, 48, 51)
    pages[50] = seal(omap)
    leaf = obj(51, 0x40000002, 11)
    struct.pack_into('<HHIHH', leaf, 32, 7, 0, 4, 0, 16)
    struct.pack_into('<6IQQ', leaf, P-40, 18, P, 16, 16, 16, 16, 4, 1)
    for i, role in enumerate(ROLES):
        oid, addr = 103+i, 60+i
        end_offset = 16*(i+1)
        struct.pack_into('<HH', leaf, 56+4*i, 16*i, end_offset)
        struct.pack_into('<QQ', leaf, 72+16*i, oid, XID)
        struct.pack_into('<IIQ', leaf, P-40-end_offset, 0, P, addr)
        block = obj(oid, 13)
        block[32:36] = b'APSB'
        block[240:256] = bytes([i+1])*16
        struct.pack_into('<H', block, 964, role)
        if role in (a.SYSTEM, a.DATA):
            block[1008:1024] = GROUP
        if role == a.SYSTEM:
            struct.pack_into('<Q', block, 56, 0x20)
            struct.pack_into('<Q', block, 216, 1)
            struct.pack_into('<Q', block, 1024, 110)
        pages[addr] = seal(block)
    pages[51] = seal(leaf)
    return pages


def inv(pages):
    return a.inventory(lambda addr: pages.get(addr, bytes(P)), SIZE)


class InstallApfs(unittest.TestCase):
    def test_named_checkpoint_omap_resolves_all_four_roles(self):
        info = inv(build())
        self.assertEqual(tuple(volume.role for volume in info), ROLES)
        outcome = a.candidate(info, GROUP)
        self.assertEqual(outcome['roles_present'], ('System', 'Data', 'Preboot', 'Recovery'))
        for key in ('seal_verified', 'snapshot_verified', 'boot_authorized', 'data_writable_verified'):
            self.assertFalse(outcome[key])

    def test_groups_roles_and_declarations_cannot_substitute_for_one_another(self):
        info = inv(build())
        system, data, preboot, recovery = info
        for candidate in (info[:1], (*info[:3], replace(recovery, role=a.PREBOOT)),
                          (system, replace(data, group=b'X'*16), preboot, recovery),
                          (system, data, replace(preboot, group=GROUP), recovery),
                          (replace(system, snapshots=0), *info[1:]), (replace(system, sealed_flag=False), *info[1:]),
                          (replace(system, integrity_oid=0), *info[1:]),
                          (system, replace(data, sealed_flag=True), preboot, recovery)):
            with self.assertRaises(ValueError):
                a.candidate(candidate, GROUP)
        with self.assertRaisesRegex(ValueError, 'expected System/Data pairing'):
            a.candidate(info, b'X'*16)

    def test_corrupt_or_aliased_live_volume_superblock_refused(self):
        for page, offset, fmt, value in ((60, 16, '<Q', XID-1), (61, 240, '16s', b'\x01'*16),
                                         (62, 32, '4s', b'NXSB'), (61, 1008, '16s', b'\x01'*16),
                                         (0, 208, '<Q', 107), (51, P-40-16+8, '<Q', 14)):
            with self.subTest(page=page, offset=offset), self.assertRaises(ValueError):
                pages = build()
                tweak(pages, page, offset, fmt, value)
                inv(pages)


if __name__ == '__main__':
    unittest.main()
