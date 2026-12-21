"""Inventory APFS volume roles in a candidate container; not a seal/boot check.

Only the live, fixed-format physical OMAP used by the bounded offline reader is
accepted. Unsupported OMAP versions and snapshots in the container OMAP fail closed.
A structural pass is never evidence of a usable Preboot, snapshot, login or Data mount.
"""
import struct
from dataclasses import dataclass

from apfs_checkpoint import checkpoint, image, inside
from r0 import require
from volume_seal import mapped, omap, u64

SYSTEM, RECOVERY, PREBOOT, DATA = 1, 4, 16, 64
SEALED = 0x20
ZERO = bytes(16)


@dataclass(frozen=True)
class Volume:
    identity: bytes
    role: int
    group: bytes
    sealed_flag: bool
    integrity_oid: int
    snapshots: int


def inventory(read, blocks):
    nx, _ = checkpoint(read, blocks)

    def read_main(addr):
        require(0 < addr < blocks and not inside(addr, nx.descriptors) and not inside(addr, nx.data),
                'volume or OMAP node outside APFS main area')
        return read(addr)

    objects = omap(read_main, nx.omap, nx.xid, blocks)
    require(set(objects) == set(nx.fs_oids), 'container OMAP does not exactly map the active volume slots')
    results = []
    identities = {ZERO, nx.identity}
    for oid in nx.fs_oids:
        page = mapped(read_main, objects, oid, 13)
        ident, group = page[240:256], page[1008:1024]
        require(page[32:36] == b'APSB' and ident not in identities and (group == ZERO or group != ident),
                'bad volume superblock, UUID or group identity')
        identities.add(ident)
        role, = struct.unpack_from('<H', page, 964)
        results.append(Volume(ident, role, group, bool(u64(page, 56) & SEALED), u64(page, 1024), u64(page, 216)))
    require(not any(v.group in identities and v.group != ZERO for v in results), 'group UUID collides with a container or volume UUID')
    return tuple(results)


def image_inventory(path):
    return image(path, inventory)


def candidate(volumes, expected_group):
    """First-install planning rule: one System/Data pair plus Preboot and Recovery."""
    require(type(volumes) is tuple and 4 == len(volumes) and all(type(v) is Volume for v in volumes) and
            type(expected_group) is bytes and len(expected_group) == 16 and expected_group != ZERO,
            'exact four-role candidate and independently expected volume group required')
    by_role = {v.role: v for v in volumes}
    ids = {v.identity for v in volumes}
    require(set(by_role) == {SYSTEM, DATA, PREBOOT, RECOVERY} and len(ids) == 4 and
            ZERO not in ids and expected_group not in ids, 'missing or duplicate install volume roles or UUIDs')
    system, data = by_role[SYSTEM], by_role[DATA]
    require(system.group == data.group == expected_group and
            by_role[PREBOOT].group == by_role[RECOVERY].group == ZERO, 'volumes do not have the expected System/Data pairing')
    require(system.sealed_flag and system.integrity_oid > 0 and system.snapshots > 0 and
            not any(v.sealed_flag or v.integrity_oid for role, v in by_role.items() if role != SYSTEM),
            'System seal/snapshot declarations missing or unexpected for writable or auxiliary volume')
    return {'roles_present': ('System', 'Data', 'Preboot', 'Recovery'), 'system_snapshot_declared': True,
            'seal_verified': False, 'snapshot_verified': False, 'boot_authorized': False, 'data_writable_verified': False}
