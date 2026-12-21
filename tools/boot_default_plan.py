"""First-install default boot plan: BootOrder + Boot#### for the internal ESP.

Builds the raw variable bytes from install_gpt_plan, then verifies them with
boot_default.verify against a synthetic inventory. The loader bytes are the
staged UniXNU (BOOTAA64.EFI). No EFI variable is read or written.
"""
import struct
from hashlib import sha256
from pathlib import Path

import boot_default
import install_gpt_plan
from r0 import require
from sources import ROOT

HEADER = boot_default.HEADER
PARTITION = boot_default.PARTITION
NODE = boot_default.NODE
END_ENTIRE = boot_default.END_ENTIRE

TREE = ROOT/'build/denali-shadow-staged/private-tree/EFI/BOOT/BOOTAA64.EFI'
FILENAME = '\\EFI\\BOOT\\BOOTAA64.EFI'


def option_bytes(destination):
    name = 'Denali first install\0'.encode('utf-16le')
    hd = PARTITION.pack(4, 1, PARTITION.size, destination.number, destination.start,
                        destination.size, destination.guid, 2, 2)
    filename = FILENAME.encode('utf-16le') + b'\0\0'
    file_node = NODE.pack(4, 4, NODE.size + len(filename)) + filename
    device_path = hd + file_node + END_ENTIRE
    return HEADER.pack(1, len(device_path)) + name + device_path


def plan():
    gpt = install_gpt_plan.plan()
    esp = gpt.partitions[0]
    destination = boot_default.Destination(esp.guid, esp.number, esp.first, esp.sectors)
    loader = TREE.read_bytes()
    require(0 < len(loader) <= 512 << 10, 'loader bytes out of bound')
    option = boot_default.Variable(boot_default.BOOT_VAR, option_bytes(destination))
    order = boot_default.Variable(boot_default.BOOT_VAR, struct.pack('<H', 1))
    target = boot_default.Partition(gpt.disk_guid, True, boot_default.ESP, 512,
                                    gpt.disk_sectors, destination)
    return boot_default.verify(order, boot_default.BootNext.ABSENT, None,
                               {1: option}, (target,), target, FILENAME, loader,
                               sha256(loader).hexdigest())


def main():
    result = plan()
    print(f"boot default plan: configured_first={result.configured_first}, "
          f"boot_current_matches={result.boot_current_matches}, cold_boot_proven={result.cold_boot_proven}")


if __name__ == '__main__':
    main()
