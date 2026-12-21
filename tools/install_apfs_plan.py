"""First-install APFS four-role plan: System, Data, Preboot, Recovery.

Deterministic UUID5 identities, System sealed with a snapshot, Data paired
with System in one volume group, Preboot and Recovery ungrouped. Verified by
install_apfs.candidate() only; no APFS bytes are written.
"""
import uuid

import install_apfs
import install_gpt_plan
from r0 import require

NS = uuid.UUID('6ba7b814-9dad-11d1-80b4-00c04fd430c8')  # NAMESPACE_DNS


def ident(name):
    return uuid.uuid5(NS, 'surface.darwin/denali/apfs/' + name).bytes


def plan(container_sectors=None):
    gpt = install_gpt_plan.plan()
    require(len(gpt.partitions) == 2, 'GPT plan must carry exactly an ESP and a Darwin container')
    darwin = gpt.partitions[1]
    if container_sectors is not None:
        require(container_sectors == darwin.sectors, 'APFS container must fill the Darwin partition')
    group = ident('volume-group')
    volumes = (
        install_apfs.Volume(ident('system'), install_apfs.SYSTEM, group, True, 1, 1),
        install_apfs.Volume(ident('data'), install_apfs.DATA, group, False, 0, 0),
        install_apfs.Volume(ident('preboot'), install_apfs.PREBOOT, bytes(16), False, 0, 0),
        install_apfs.Volume(ident('recovery'), install_apfs.RECOVERY, bytes(16), False, 0, 0),
    )
    return install_apfs.candidate(volumes, group)


def main():
    result = plan()
    print(f"APFS plan: {result['roles_present']}, system_snapshot_declared={result['system_snapshot_declared']}, "
          f"seal_verified={result['seal_verified']}, boot_authorized={result['boot_authorized']}")


if __name__ == '__main__':
    main()
