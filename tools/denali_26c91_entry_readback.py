"""Complete only the read-only verification of the staged SSD08 on the original attachment."""
import os
import sys
import json
from pathlib import Path
from denali_26c91_entry_usb import WORK, SWITCH, usb, current, inputs, predecessor, bundle, store, sha, require, ROOT

LOG='dc2f2fd4bf1ebf5a050bc32c0c324d94c6f0e89ad70fe500004c0cecb0ad195c'
ATTACH='e378783e7d7f63b3f5ca2283630fb063bfe0b729461cdab18809fcbafa6da34a'


def finish():
    attachment, = WORK.glob('attachment-*.json')
    local, = WORK.glob('ssd-a91-usb-prior-*/'+Path(SWITCH.backup).name)
    receipt = WORK/'usb-readback.json'
    require(sha(WORK/'deploy.log')==LOG and sha(attachment)==ATTACH and not os.path.lexists(receipt), 'other stage')
    old, new = inputs()
    prior = predecessor()
    session = json.loads(attachment.read_bytes())
    whole, part = usb.find_target()

    def guard():
        require(sha(attachment) == ATTACH and current(whole, part, prior)==session, 'different connection')

    guard()
    original = local.read_bytes()
    result = old | new | {SWITCH.backup:old[usb.ACTIVE]}
    require(sha(local)==old[usb.ACTIVE] and len(result)==183, 'stage')
    paths={'EFI/BOOT/BOOTAA64.EFI',usb.ACTIVE}
    paths.update(bundle.PAYLOAD+n for n in
                 ('SsdNs7.efi','SsdC91.efi','SsdRead.efi','SsdGpt.efi','CpuFeatures.efi'))
    active={k:old[k] for k in paths}
    dev = usb.mounted(whole, part, True)
    for k in [*new, SWITCH.backup]:
        p = usb.MOUNT/k
        require(p.lstat().st_dev==dev and p.resolve(strict=True)==p and sha(p)==result[k], 'staged bytes')
    require(not os.path.lexists(usb.MOUNT/SWITCH.pending), 'incomplete menu change')
    guard()
    print('Same attachment and complete staged SSD08 verified. Read-only verification only.', flush=True)
    print(usb.disk('unmount', part).decode().strip(), flush=True)
    guard()
    print(usb.disk('mount', 'readOnly', part).decode().strip(), flush=True)
    guard()
    dev = usb.mounted(whole, part, False)
    print('Checking 183 files on the read-only remount', flush=True)
    usb.verify(usb.MOUNT, result, dev)
    require(result == old | new | {SWITCH.backup: old[usb.ACTIVE]} and len(result) == 183 and
            sum(result[k] == v for k, v in old.items()) == 177 and not os.path.lexists(usb.MOUNT/SWITCH.pending) and
            (usb.MOUNT/SWITCH.backup).read_bytes() == local.read_bytes() == original, 'readback or rollback mismatch')
    guard()
    print(usb.disk('eject', whole).decode().strip(), flush=True)
    require(not os.path.ismount(usb.MOUNT), 'still mounted')
    store(receipt, {'prior_receipt_sha256_by_path': old, 'preflight_sha256': active, 'read_only_remount_sha256': result, 'volume_uuid': usb.UUID,
                    'whole_bytes': usb.SIZE, 'disk_at_deployment': whole, 'partition_at_deployment': part,
                    'local_rollback': str(local.relative_to(ROOT)), 'ejected': True, 'hardware_execution': False,
                    'internal_media_modified': False})
    print(receipt, len(result), 'files verified', flush=True)


if __name__ == '__main__':
    os.umask(0o077)
    require(len(sys.argv) == 1, 'no parameters')
    finish()
