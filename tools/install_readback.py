"""Join installer image read-back gates on one immutable regular file, never a device.

A pass states that the model disk has the expected GPT, loader bytes, APFS role
inventory and separately supplied UEFI preference. It is not an installer, authenticates
no APFS contents, and proves no hardware identity, firmware boot or runtime behavior.
"""
from dataclasses import dataclass

import boot_default
import esp_fat
import install_apfs
import install_gpt
from apfs_checkpoint import PAGE
from r0 import require

APFS_FACTOR = PAGE//install_gpt.SECTOR


@dataclass(frozen=True)
class Plan:
    layout: install_gpt.Layout
    group: bytes
    loader_sha256: str
    disk_identity: bytes  # independent expected device identity, not the GPT disk GUID


@dataclass(frozen=True)
class Variables:
    order: boot_default.Variable
    next_boot: boot_default.BootNext
    current: boot_default.Variable | None
    options: dict
    inventory: tuple


def image(path, plan, variables):
    require(type(plan) is Plan and type(variables) is Variables, 'missing independent installation plan or variable capture')

    def audit(capture, read):
        layout = install_gpt.match(capture, plan.layout)
        esp, container = layout.partitions

        def relative(partition, lba, count):
            require(0 <= lba < partition.sectors and 0 < count <= partition.sectors-lba, 'read crosses a GPT partition boundary')
            return read(partition.first+lba, count*install_gpt.SECTOR)

        loader = esp_fat.loader(lambda lba, count: relative(esp, lba, count), esp.sectors, plan.loader_sha256)
        require(container.sectors % APFS_FACTOR == 0, 'APFS partition does not contain whole blocks')
        apfs = install_apfs.inventory(lambda block: relative(container, block*APFS_FACTOR, APFS_FACTOR),
                                      container.sectors//APFS_FACTOR)
        structure = install_apfs.candidate(apfs, plan.group)
        expected = boot_default.Partition(plan.disk_identity, True, esp.type_guid, install_gpt.SECTOR,
                                          layout.disk_sectors, layout.esp())
        selection = boot_default.verify(variables.order, variables.next_boot, variables.current, variables.options,
                                        variables.inventory, expected, esp_fat.FILENAME, loader, plan.loader_sha256)
        return {**structure, 'gpt_matches_plan': True, 'loader_bytes_match': True,
                'configured_first': selection.configured_first, 'cold_boot_proven': False, 'hardware_identity_verified': False}

    return install_gpt.audit_image(path, audit)
