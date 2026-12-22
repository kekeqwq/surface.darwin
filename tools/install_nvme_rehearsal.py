"""Cold-menu rehearsal on a synthetic Denali-sized GPT disk, never a device writer.

The APFS partition is deliberately blank; neither native NVMe takeover nor
installation, authentication, persistence, or hardware cold boot is claimed.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import tempfile

import esp_install
import esp_install_paths
import install_gpt
import install_gpt_plan
from r0 import require
from sources import ROOT

SECTOR = install_gpt.SECTOR
CHUNK = 1 << 20
RECORD = ROOT/'evidence/denali-install-esp-paths-tcg.json'
IMAGE_NAME = 'DenaliSyntheticNvme.img'


def place_esp(image, source, layout):
    part = layout.partitions[0]
    start, length = part.first*SECTOR, (part.last-part.first+1)*SECTOR
    require(part.type_guid == install_gpt.ESP_TYPE and image.seek(0, os.SEEK_END) == layout.disk_sectors*SECTOR and
            source.seek(0, os.SEEK_END) == length and length % SECTOR == 0 and
            part.first >= layout.first_usable and part.last < layout.partitions[1].first,
            'ESP placement does not fit the reviewed GPT extent')
    source.seek(0)
    image.seek(start)
    digest = hashlib.sha256()
    zero = bytes(CHUNK)
    for pos in range(0, length, CHUNK):
        expected = min(CHUNK, length-pos)
        data = source.read(expected)
        require(len(data) == expected, 'short ESP input')
        digest.update(data)
        if data == zero[:expected]:
            # The destination is an exclusive GPT fixture with an unused sparse ESP region.
            image.seek(expected, os.SEEK_CUR)
        else:
            require(image.write(data) == expected, 'short fixture ESP write')
    require(image.tell() == start+length and not source.read(1), 'ESP extent boundary changed')
    return digest.hexdigest()


def partition_reader(read, part):
    sectors = part.last-part.first+1

    def volume(lba, count):
        require(type(lba) is int and type(count) is int and 0 <= lba < sectors and
                0 < count <= min(64, sectors-lba), 'read outside the GPT ESP extent')
        return read(part.first+lba, count*SECTOR)
    return volume, sectors


def readback(path, layout, expected_esp, expected_loader):
    def audit(capture, read):
        install_gpt.match(capture, layout)
        esp, blank = layout.partitions
        volume, sectors = partition_reader(read, esp)
        digest = hashlib.sha256()
        for lba in range(0, sectors, 64):
            digest.update(volume(lba, min(64, sectors-lba)))
        require(digest.hexdigest() == expected_esp, 'composite ESP differs from qualified source bytes')
        fallback = esp_install_paths.audit_loader_sectors(volume, sectors)
        require(fallback == expected_loader, 'composite EFI fallback path differs')
        witnesses = (blank.first, (blank.first+blank.last)//2, blank.last-7)
        require(all(read(lba, 4096) == bytes(4096) for lba in witnesses), 'unexpected data in blank APFS witnesses')
        return {'sectors': layout.disk_sectors, 'partition_extents':
                [[p.label, p.first, p.last] for p in layout.partitions],
                'esp_sha256': digest.hexdigest(), 'fallback_loader_sha256': fallback,
                'blank_apfs_witness_lbas': list(witnesses)}
    return install_gpt.audit_image(path, audit)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--tcg-menu', action='store_true', help='cold boot synthetic NVMe to EDK2 menu only')
    args = parser.parse_args()
    require(os.geteuid() and shutil.disk_usage(ROOT).free > 11 << 30, 'non-root, local build and 11 GiB free required')
    os.umask(0o077)
    record = json.loads(RECORD.read_text())
    source = ROOT/record['build']/record['image']
    s = source.lstat()
    require(source.resolve(strict=True) == source and stat.S_ISREG(s.st_mode) and s.st_mode & 0o777 == 0o400 and
            s.st_size == esp_install.SECTORS*SECTOR, 'wrong frozen source ESP fixture')
    source_sha = record['image_sha256']
    require(esp_install_paths.file_sha(source) == source_sha, 'qualified standalone ESP bytes differ')
    loader_sha = json.loads((source.parent/'verified.json').read_text())['paths']['EFI/BOOT/BOOTAA64.EFI']
    require(esp_install_paths.audit_loader(source) == loader_sha, 'qualified standalone fallback differs')
    work = Path(tempfile.mkdtemp(prefix='install-nvme-rehearsal-', dir=ROOT/'build')).resolve()
    print(work, flush=True)
    image = work/IMAGE_NAME
    layout = install_gpt_plan.plan(install_gpt_plan.DENALI_SECTORS)
    install_gpt_plan.write_image(image, layout)
    image.chmod(0o600)
    with image.open('r+b') as dst, source.open('rb') as src:
        require(place_esp(dst, src, layout) == source_sha, 'ESP source changed while copying')
        dst.flush()
        os.fsync(dst.fileno())
    image.chmod(0o400)
    before = readback(image, layout, source_sha, loader_sha)
    result = {'scope': 'local synthetic GPT and ESP only; APFS partition never initialized; no device I/O',
              'readback': before, 'install_ready': False, 'erase_authorized': False}
    if args.tcg_menu:
        result['tcg_menu'] = esp_install_paths.capture_menu(work, image, nvme=True)
        require(readback(image, layout, source_sha, loader_sha) == before, 'GPT/ESP changed during read-only TCG')
        result['cold_boot_scope'] = 'emulated NVMe, fresh EDK2 variables, no keys, no kernel transfer'
    report = json.dumps(result, indent=2, sort_keys=True)+'\n'
    (work/'verified.json').write_text(report)
    print(report, end='')


if __name__ == '__main__':
    main()
