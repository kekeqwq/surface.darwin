"""Build and verify a local install-ESP path rehearsal, never a device writer.

Uses mtools to exercise FAT32 long names and the actual UniXNU/DarwinBoot
filename contract. The candidate has no system root; it is not deployable.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import struct
import subprocess
import tempfile
import tomllib

import denali_prevm_bounds
import denali_shadow
import esp_fat
import esp_install
from r0 import require
from sources import ROOT

PREFIX = 'EFI/UniXNU/'
KERNEL_REL = 'Payloads/kernel.macho'
DRIVER_REL = 'Payloads/DarwinBoot.efi'
CONFIG_PATH = PREFIX+'unixnu.toml'
DRIVER = PREFIX+DRIVER_REL
KERNEL = PREFIX+KERNEL_REL
ADT = KERNEL+'.adt'
TRUST = KERNEL+'.trustcache'
PATHS = {esp_install.UNIXNU, CONFIG_PATH, DRIVER, KERNEL, ADT, TRUST}
CONFIG = b'''version = 1
[boot]
timeout = -1
default = "denali"
[kits]
autoload = false
[[driver]]
path = "Payloads/DarwinBoot.efi"
[[entry]]
id = "denali"
title = "Denali offline ESP path rehearsal (no root)"
type = "xnu"
path = "Payloads/kernel.macho"
'''


def validate_paths(config, paths):
    tree = tomllib.loads(config.decode('ascii'))
    require(tree['boot'] == {'timeout': -1, 'default': 'denali'} and
            tree['kits'] == {'autoload': False}, 'not the manual rehearsal config')
    entry, = tree['entry']
    driver, = tree['driver']
    require(entry['type'] == 'xnu' and entry['id'] == tree['boot']['default'] and
            driver == {'path': DRIVER_REL} and entry['path'] == KERNEL_REL,
            'wrong driver or boot entry')
    kernel = PREFIX+entry['path']
    expect = {esp_install.UNIXNU, CONFIG_PATH, PREFIX+driver['path'], kernel,
              kernel+'.adt', kernel+'.trustcache'}
    listed = [name.casefold() for name in paths]
    require(len(listed) == len(expect) and set(listed) == {p.casefold() for p in expect},
            'missing, aliased or extra ESP path')
    for path in paths:
        require(PurePosixPath(path).as_posix() == path and not path.startswith('/') and
                '..' not in PurePosixPath(path).parts, 'nonlocal ESP path')
    return sorted(expect)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def file_sha(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def redundant_lfn(raw, short):
    """Accept only a single, exactly redundant LFN on an 8.3 path ancestor."""
    require(len(raw) == 32 and raw[0] == 0x41 and raw[11:13] == b'\x0f\0' and
            raw[26:28] == b'\0\0' and len(short) == 11, 'malformed fallback LFN')
    checksum = 0
    for b in short:
        checksum = (((checksum >> 1) | ((checksum & 1) << 7)) + b) & 255
    require(raw[13] == checksum, 'fallback LFN checksum mismatch')
    units = struct.unpack('<13H', raw[1:11]+raw[14:26]+raw[28:32])
    require(0 in units, 'unterminated fallback LFN')
    end = units.index(0)
    base, ext = short[:8].rstrip(b' '), short[8:].rstrip(b' ')
    expected = base + (b'.'+ext if ext else b'')
    require(tuple(expected) == units[:end] and all(w == 0xffff for w in units[end+1:]),
            'non-redundant fallback LFN')


def fallback_lookup(fat, directory, name):
    pending = found = None
    ended = False
    for data in fat.chain(directory):
        for pos in range(0, len(data), 32):
            raw = data[pos:pos+32]
            if raw[0] in (0, 0xe5) or ended:
                require(pending is None, 'orphan fallback LFN')
                ended |= raw[0] == 0
                continue
            if raw[11] == 0x0f:
                require(pending is None, 'multiple fallback LFN slots')
                pending = raw
                continue
            if pending is not None:
                redundant_lfn(pending, raw[:11])
                pending = None
            if raw[:11].upper() == name:
                require(raw[:11] == name and found is None and not raw[11] & 0xc8 and not raw[12],
                        'ambiguous fallback short name')
                hi, = struct.unpack_from('<H', raw, 20)
                lo, size = struct.unpack_from('<HI', raw, 26)
                found = esp_fat.Object(fat.cluster((hi << 16) | lo), size, bool(raw[11] & 0x10))
    require(found is not None and pending is None, 'missing fallback entry or trailing LFN')
    return found


def audit_loader_sectors(read, sectors):
    # Independent sector reader; only exact-redundant 8.3 companions are accepted.
    fat = esp_fat.Fat(read, sectors)
    entry = esp_fat.Object(fat.root, 0, True)
    for name in (b'EFI        ', b'BOOT       ', b'BOOTAA64EFI'):
        require(entry.directory and entry.length == 0, 'wrong removable boot path')
        entry = fallback_lookup(fat, entry, name)
    require(not entry.directory and 0 < entry.length <= esp_fat.MAX_BYTES,
            'invalid removable loader size')
    return digest(b''.join(fat.chain(entry))[:entry.length])


def audit_loader(image):
    with image.open('rb') as f:
        def read(lba, count):
            f.seek(lba*512)
            return f.read(count*512)
        return audit_loader_sectors(read, esp_install.SECTORS)


def build(work, tools):
    require(work.parent == ROOT/'build' and work.resolve() == work, 'private local build only')
    tools = tools.resolve(strict=True)
    # mtools is multicall: preserve the invoked basename instead of resolving its symlink.
    mtools = {name: tools/name for name in ('mformat', 'mmd', 'mcopy', 'mdir')}
    require(all(p.is_file() and os.access(p, os.X_OK) for p in mtools.values()), 'missing mtools executable')
    env = {'LC_ALL': 'C', 'PATH': str(tools)+':/usr/bin:/bin', 'HOME': str(work),
           'MTOOLSRC': '/dev/null'}
    image = work/'DenaliInstallPaths.img'

    def run(name, *args, short=False, **kwargs):
        active_env = env | ({'MTOOLS_NO_VFAT': '1'} if short else {})
        return subprocess.run([str(mtools[name]), '-i', str(image), *args], env=active_env,
                              check=True, timeout=90, **kwargs)

    c2 = esp_install.C2
    verified = json.loads((c2/'verified.json').read_text())
    release = denali_shadow.MODULE/'OUTPUT/DarwinBoot.efi'
    planned = {esp_install.UNIXNU: esp_install.TREE/esp_install.UNIXNU,
               DRIVER: release, KERNEL: c2/'kernel.macho', TRUST: c2/'kernel.macho.trustcache',
               ADT: work/'kernel.macho.adt', CONFIG_PATH: work/'unixnu.toml'}
    require(file_sha(release) == denali_shadow.EFI_SHA and file_sha(planned[KERNEL]) == verified['sha256'] and
            file_sha(planned[TRUST]) == verified['trust_sha256'], 'wrong pinned EFI or C2 inputs')
    template = ROOT/'build/c2-dry-f_e41byx/c2.macho.adt'
    planned[ADT].write_bytes(denali_prevm_bounds.field_adt(template.read_bytes(), os.urandom(256)))
    planned[CONFIG_PATH].write_bytes(CONFIG)
    expected = validate_paths(CONFIG, planned)
    hashes = {p: file_sha(planned[p]) for p in expected}
    with image.open('xb') as f:
        f.truncate(esp_install.SECTORS*512)
    run('mformat', '-T', str(esp_install.SECTORS), '-F', '-c', '8', '::', short=True)
    # Keep fallback path ancestors strictly 8.3; LFNs only under Payloads.
    for directory in ('EFI', 'EFI/BOOT', 'EFI/UNIXNU', 'EFI/UNIXNU/PAYLOADS'):
        run('mmd', '::/'+directory, short=True)
    for p in expected:
        run('mcopy', str(planned[p]), '::/'+p, short=p == esp_install.UNIXNU)
    image.chmod(0o400)
    require(audit_loader(image) == hashes[esp_install.UNIXNU], 'independent fallback loader mismatch')
    output = run('mdir', '-b', '-s', '::/', stdout=subprocess.PIPE).stdout.decode('ascii')
    live = [p[3:] for p in output.splitlines() if p.startswith('::/') and not p.endswith('/')]
    validate_paths(CONFIG, live)
    with tempfile.TemporaryDirectory(dir=work) as out:
        for p in expected:
            staged = Path(out)/'payload'
            run('mcopy', '::/'+p, str(staged))
            require(file_sha(staged) == hashes[p], 'ESP byte readback mismatch: '+p)
            staged.unlink()
    return {'scope': 'local FAT32 rehearsal; no root, firmware boot, deployment or installation',
            'image_bytes': image.stat().st_size, 'paths': hashes,
            'independent_8_3_uefi_fallback': True, 'install_ready': False}


MENU_LINES = (
    r'UNIXNU: config: loaded \EFI\UniXNU\unixnu.toml',
    'DARWINBOOT: loader v2 installed EL1',
    r'UNIXNU: driver \EFI\UniXNU\Payloads\DarwinBoot.efi (config): started',
    "UNIXNU: menu: shown 1 entries, default 0 'denali', timeout -1 ms",
)


def menu_observation(data):
    require(len(data) < 1 << 20, 'overlarge menu serial')
    raw = data.decode('ascii', errors='replace')
    cursor = 0
    for line in MENU_LINES:
        require(raw.count(line) == 1 and (offset := raw.find(line, cursor)) >= cursor,
                'missing, repeated or out-of-order menu marker')
        cursor = offset+len(line)
    require('DARWINBOOT: ARM64 va=' not in raw and 'Exiting boot services' not in raw,
            'unexpected kernel launch marker')
    return list(MENU_LINES)


def nvme_menu_observation(data):
    markers = menu_observation(data)
    tag = b'"UEFI QEMU NVMe Ctrl DENALISYNTHETIC 1"'
    boot = [line for line in data.splitlines() if b'BdsDxe: starting Boot' in line and tag in line]
    require(len(boot) == 1 and b'/NVMe(' in boot[0] and data.find(boot[0]) < data.find(MENU_LINES[0].encode()),
            'no unique emulated NVMe firmware boot selection before menu')
    return ['EDK2 selected the synthetic NVMe namespace without input', *markers]


def capture_menu(work, image, *, nvme=False):
    import lease
    import probe
    import span_image

    require(image.parent == work and image.is_file() and not image.is_symlink() and
            image.stat().st_mode & 0o777 == 0o400 and shutil.disk_usage(work).free > 11 << 30 and
            not (work/'vars.fd').exists(), 'read-only local image, free space and fresh variables required')
    qemu, _ = lease.firmware()
    require(lease.digest(qemu) == span_image.QEMU, 'wrong fixed QEMU executable')
    args = probe.tcg_args(work, True, 1024)
    old = 'if=none,id=esp,format=raw,readonly=on,file=fat:synthetic'
    require(args.count(old) == 1 and Path(qemu) == args[0] and
            lease.digest(work/'vars.fd') == lease.FIRMWARE['edk2-arm-vars.fd'] and
            args[args.index('-nic')+1] == 'none' and args[args.index('-smp')+1] == '1', 'unexpected TCG inputs')
    args[args.index(old)] = f'if=none,id=esp,format=raw,readonly=on,file={image}'
    if nvme:
        args[args.index('virtio-blk-pci,drive=esp')] = 'nvme,drive=esp,serial=DENALISYNTHETIC'
    serial = work/'menu-serial.log'
    with serial.open('xb') as log, subprocess.Popen(args, cwd=work, stdin=subprocess.DEVNULL,
                                                    stdout=log, stderr=subprocess.STDOUT) as guest:
        try:
            guest.wait(timeout=28)
        except subprocess.TimeoutExpired:
            guest.terminate()
            try:
                guest.wait(timeout=10)
            except subprocess.TimeoutExpired:
                guest.kill()
                guest.wait(timeout=10)
        else:
            raise ValueError('guest exited instead of waiting at the manual menu')
    require(serial.stat().st_size < 1<<20, 'overlarge menu serial')
    data = serial.read_bytes()
    return nvme_menu_observation(data) if nvme else menu_observation(data)


def tcg_menu(work):
    image = work/'DenaliInstallPaths.img'
    original = file_sha(image)
    markers = capture_menu(work, image)
    require(file_sha(image) == original, 'read-only ESP changed during TCG')
    return {'scope': 'TCG raw read-only FAT32; EDK2 to UniXNU to DarwinBoot driver and menu only; no key input',
            'markers': markers, 'image_sha256': original}


def main():
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.add_argument('--mtools-bin', type=Path)
    p.add_argument('--tcg-menu', action='store_true', help='check the actual FAT image in pinned TCG with no key input')
    args = p.parse_args()
    require(os.geteuid() != 0, 'offline ESP rehearsal is non-root')
    executable = shutil.which('mformat')
    require(args.mtools_bin is not None or executable, 'mtools is required')
    tools = args.mtools_bin or Path(executable).parent
    work = Path(tempfile.mkdtemp(prefix='install-esp-paths-', dir=ROOT/'build'))
    print(work, flush=True)
    result = build(work, tools)
    (work/'verified.json').write_text(json.dumps(result, indent=2, sort_keys=True)+'\n')
    if args.tcg_menu:
        result['tcg_menu'] = tcg_menu(work)
        (work/'menu.json').write_text(json.dumps(result['tcg_menu'], indent=2, sort_keys=True)+'\n')
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
