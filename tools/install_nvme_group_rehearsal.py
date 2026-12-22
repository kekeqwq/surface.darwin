"""Composite synthetic NVMe: qualified ESP plus a frozen four-role APFS fixture.

Only reads a verified macOS virtual store and writes a new regular sparse file.
No device argument, live installer, filesystem expansion or authentic OS payload.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import tempfile

import esp_install_paths as esp
import install_data_host as host
import install_gpt as gpt
import install_gpt_plan as plan
import install_nvme_rehearsal as rehearsal
from r0 import require
from sources import ROOT

DATA_RECORD = ROOT/'evidence/denali-install-data-seed-host.json'
SECTOR = gpt.SECTOR
CHUNK = rehearsal.CHUNK
STORE_BYTES = 4085211136


def read_store_header(data, length):
    require(len(data) == 4096 and data[32:36] == b'NXSB' and
            struct.unpack_from('<IQ', data, 36) == (4096, length//4096) and length % 4096 == 0,
            'APFS base superblock differs from the frozen store geometry')


def extent(layout, length):
    esp_part, apfs = layout.partitions
    start = apfs.first * SECTOR
    capacity = (apfs.last-apfs.first+1) * SECTOR
    require(esp_part.type_guid == gpt.ESP_TYPE and apfs.type_guid == gpt.APFS_TYPE and
            layout.first_usable <= esp_part.first <= esp_part.last < apfs.first <= apfs.last and
            0 < length <= capacity-3*4096 and length % 4096 == 0 and
            start % 4096 == 0 and apfs.last <= layout.last_usable, 'APFS fixture does not fit GPT extent')
    return start, capacity


def copy_store(dst, read, layout, length):
    """Copy a bounded original store to an exclusive, zero-filled destination."""
    start, _ = extent(layout, length)
    require(dst.seek(0, os.SEEK_END) == layout.disk_sectors*SECTOR, 'incorrect composite geometry')
    dst.seek(start)
    digest = hashlib.sha256()
    zero = bytes(CHUNK)
    for i in range(0, length, CHUNK):
        size = min(CHUNK, length-i)
        data = read(size)
        require(len(data) == size, 'short APFS source read')
        if not i:
            read_store_header(data[:4096], length)
        digest.update(data)
        if data == zero[:size]:
            dst.seek(size, os.SEEK_CUR)
        else:
            require(dst.write(data) == size, 'short APFS fixture write')
    require(dst.tell() == start+length, 'APFS fixture copy escaped its reviewed extent')
    return digest.hexdigest()


def stamp(path):
    s = path.lstat()
    require(path.resolve(strict=True) == path and stat.S_ISREG(s.st_mode) and s.st_uid == os.getuid() and
            s.st_nlink == 1, 'not an owned private image file')
    return s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns


def unmounted(image):
    require(not any(i.get('image-path') == str(image) for i in host.plist(host.H, 'info', '-plist')['images']),
            'fixture already attached')


def probe_store(image, dst, layout):
    original = stamp(image)
    unmounted(image)
    try:
        host.run(host.H, 'attach', '-plist', '-nomount', '-readonly', str(image))
        disk, _, container, writable = host.attached(image)
        group = host.inventory(image, grouped=True)
        store, = container['PhysicalStores']
        ident, length = store['DeviceIdentifier'], int(store['Size'])
        require(not writable and ident.startswith(disk+'s') and length == STORE_BYTES,
                'unexpected virtual source partition')
        stat_info = host.plist(host.D, 'info', '-plist', ident)
        require(stat_info['ParentWholeDisk'] == disk and stat_info['DeviceIdentifier'] == ident and
                stat_info['BusProtocol'] == 'Disk Image' and stat_info['Internal'] is False and
                stat_info['Writable'] is False, 'unsafe APFS source store')
        require(ident.removeprefix(disk+'s').isdigit(), 'not a virtual partition name')
        raw = Path('/dev/r'+ident)
        identity = raw.lstat()
        require(stat.S_ISCHR(identity.st_mode), 'unexpected virtual raw store node')
        fd = os.open(raw, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        with os.fdopen(fd, 'rb', buffering=0) as source:
            require(os.fstat(fd).st_rdev == identity.st_rdev, 'virtual source changed')
            digest = copy_store(dst, source.read, layout, length)
        require(host.inventory(image, grouped=True) == group, 'source APFS identities changed during read')
    finally:
        host.detach(image)
    require(stamp(image) == original, 'read-only source file changed')
    return digest, group


def readback(path, layout, esp_sha, fallback, store_sha, length=STORE_BYTES):
    def audit(capture, read):
        gpt.match(capture, layout)
        esp_part, apfs = layout.partitions
        volume, sectors = rehearsal.partition_reader(read, esp_part)
        esp_hash, apfs_hash = hashlib.sha256(), hashlib.sha256()
        for lba in range(0, sectors, 64):
            esp_hash.update(volume(lba, min(64, sectors-lba)))
        require(esp_hash.hexdigest() == esp_sha and esp.audit_loader_sectors(volume, sectors) == fallback,
                'composite ESP differs from the qualified source')
        start, capacity = extent(layout, length)
        read_store_header(read(apfs.first, 4096), length)
        budget = gpt.TABLE_BYTES*2
        for offset in range(0, length, budget):
            apfs_hash.update(read((start+offset)//SECTOR, min(budget, length-offset)))
        require(apfs_hash.hexdigest() == store_sha, 'composite APFS source extent changed')
        witnesses = ((start+length)//SECTOR, (start+(capacity+length)//2)//SECTOR, apfs.last-7)
        require(all(read(lba, 4096) == bytes(4096) for lba in witnesses), 'composite APFS tail witness changed')
        return {'disk_sectors': layout.disk_sectors, 'partition_extents':
                [[p.label, p.first, p.last] for p in layout.partitions], 'esp_sha256': esp_sha,
                'fallback_sha256': fallback, 'apfs_fixture_bytes': length, 'apfs_fixture_sha256': store_sha}
    return gpt.audit_image(path, audit)


def verify_group(image, group, record):
    original = stamp(image)
    unmounted(image)
    try:
        host.run(host.H, 'attach', '-plist', '-nomount', '-readonly', '-imagekey', 'diskimage-class=CRawDiskImage', str(image))
        require(host.inventory(image, grouped=True) == group, 'mixed-image roles or UUIDs differ')
        mount = host.mount_data(image, readonly=True)
        transaction = mount/'denali-transaction.bin'
        data = hashlib.shake_256(b'Denali synthetic Data persistence testcase').digest(65537)
        info = transaction.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_size == len(data) and info.st_mode & 0o777 == 0o600 and
                transaction.read_bytes() == data, 'mixed-image Data witness changed')
        namespace = host.seed_summary(host.seed_inventory(mount/'denali-seed-fixture'))
        require(namespace['names'] == record['seed']['names'] and
                namespace['namespace_sha256'] == record['seed']['namespace_sha256'], 'mixed-image Data namespace changed')
    finally:
        host.detach(image)
    require(stamp(image) == original, 'read-only composite changed while attached')
    return {'four_roles': True, 'exact_group_and_volume_uuids': True, 'namespace': namespace,
            'transaction_bytes': len(data), 'transaction_sha256': hashlib.sha256(data).hexdigest()}


def main():
    require(os.geteuid() != 0 and len(os.sys.argv) == 1 and shutil.disk_usage(ROOT).free > 11 << 30,
            'non-root, pinned synthetic fixtures and 11 GiB free; no paths or devices accepted')
    os.umask(0o077)
    er = json.loads(rehearsal.RECORD.read_text())
    dr = json.loads(DATA_RECORD.read_text())
    frozen_esp = ROOT/er['build']/er['image']
    frozen_apfs = ROOT/dr['build']/'DenaliData.sparseimage'
    stamp(frozen_esp)
    require(frozen_esp.stat().st_mode & 0o777 == 0o400, 'ESP source is not frozen')
    fallback = json.loads((frozen_esp.parent/'verified.json').read_text())['paths']['EFI/BOOT/BOOTAA64.EFI']
    work = Path(tempfile.mkdtemp(prefix='install-nvme-group-', dir=ROOT/'build')).resolve()
    print(work, flush=True)
    image = work/'DenaliSyntheticGroup.img'
    layout = plan.plan(plan.DENALI_SECTORS)
    plan.write_image(image, layout)
    image.chmod(0o600)
    with image.open('r+b') as dst, frozen_esp.open('rb') as src:
        require(rehearsal.place_esp(dst, src, layout) == er['image_sha256'], 'qualified ESP bytes differ')
        store, group = probe_store(frozen_apfs, dst, layout)
        dst.flush()
        os.fsync(dst.fileno())
    image.chmod(0o400)
    before = readback(image, layout, er['image_sha256'], fallback, store)
    menu = esp.capture_menu(work, image, nvme=True)
    mounted = verify_group(image, group, dr)
    require(readback(image, layout, er['image_sha256'], fallback, store) == before,
            'composite changed after QEMU and host readonly mount')
    report = {'scope': 'Synthetic file only; EDK2 cold NVMe menu and independent macOS read-only attachment',
              'readback': before, 'tcg_menu': menu, 'host_apfs_readback': mounted,
              'apfs_not_expanded': True, 'xnu_started': False, 'install_ready': False, 'erase_authorized': False}
    (work/'verified.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
