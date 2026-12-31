"""Prepare and rehearse a local, single-core Denali GIC survey bundle. Never writes a device."""
import argparse
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import tomllib

from adt import decode
import efi
from handoff import MODULES
from lease import firmware
import marker_live
from marker_rehearsal import GIC_MARKER_SHA
from probe import tcg_args
from r0 import require, sha
from sources import ROOT

PRIOR = ROOT/'build/marker-live-hrw8iu_k'
PRIOR_MENU = '73bd072a796ca0ff568a67dfec0bff93288e60685e2142b4883b5c06c27d0653'
SIMD_EFI = '11482fd16e4015afb314d4a431c08bc122ba333d29cc5fd83876302a5edb16cb'
ADT_SHA = '7a58e1e6234b3bfc3d8e038fecef7e355c48dafd32a33c063927f66a96bb5b52'
CPU_SHA = '1717087d42c922c2a1b3b1083a63a46cf0d1f95ebb92e2d6f6beff702013aab5'
FALLBACK_SHA = '33ea3f5bb7a8707b00ad229c766c6bcd839633885d535574185a8bfd5c1db2ac'
GENFW_SHA = '7ab7a49cb2a92596fe9e45017dfc789fec83d01167f2bb5c6da2376dc4cbe402'
TITLE = 'Denali GIC survey - read-only terminal test'
MENU_WITNESSES = (r'UNIXNU: config: loaded \EFI\UniXNU\unixnu.toml',
                  'DARWINBOOT: loader v2 installed EL1',
                  r'UNIXNU: driver \EFI\UniXNU\Payloads\GicMarker.efi (config): started',
                  "UNIXNU: menu: shown 2 entries, default 1 'cpu-features', timeout -1 ms")


def menu(prior):
    source = tomllib.loads(prior)
    require(source['boot'] == {'timeout': -1, 'default': 'simd-marker'} and
            source['driver'] == [{'path': 'Payloads/SimdMarker.efi'}] and
            [e['id'] for e in source['entry']] == ['simd-marker', 'cpu-features'], 'unexpected prior menu')
    result = (prior.replace('default = "simd-marker"', 'default = "cpu-features"')
              .replace('SimdMarker.efi', 'GicMarker.efi').replace('simd-marker', 'gic-marker')
              .replace('Denali SIMD handoff - terminal test', TITLE))
    expected = tomllib.loads(result)
    require(expected['boot'] == {'timeout': -1, 'default': 'cpu-features'} and
            expected['driver'] == [{'path': 'Payloads/GicMarker.efi'}] and
            expected['entry'][0]['args'] == 'window-auto=0' and expected['entry'][0]['title'] == TITLE and
            'confirm' in expected['entry'][0] and expected['entry'][1] == source['entry'][1] and
            expected['kits'] == {'autoload': False}, 'wrong field menu transition')
    return result


def inspect_adt(path):
    require(sha(path) == ADT_SHA, 'not the qualified single-core synthetic ADT')
    nodes = decode(path.read_bytes())
    require([name for name in nodes if name.startswith('/cpus/')] == ['/cpus/cpu0'] and
            nodes['/cpus/cpu0']['reg'] == bytes(4) and '/psci' not in nodes and
            not (set(nodes['/chosen/memory-map']) - {'name'}), 'not a single-core no-sidecar ADT')


def sections(data):
    pe, = struct.unpack_from('<I', data, 60)
    count, = struct.unpack_from('<H', data, pe+6)
    optional, = struct.unpack_from('<H', data, pe+20)
    return {name.rstrip(b'\0'): data[pos:pos+length] for name, _, _, length, pos in
            (struct.unpack_from('<8s4I', data, pe+24+optional+i*40) for i in range(count))}


def convert(genfw, src, dest):
    subprocess.run([genfw, '-e', 'UEFI_DRIVER', '-o', dest, src], check=True, timeout=20)
    raw, final = sections(src.read_bytes()), sections(dest.read_bytes())
    efi.inspect(dest.read_bytes(), dest.stem, 11)
    require(all(raw[s] and raw[s] == final[s] for s in (b'.text', b'.reloc')), 'GenFw changed execution or relocations')


def observe_menu(data, witnesses=MENU_WITNESSES):
    require(len(data) < 1 << 20, 'console budget')
    raw = data.decode('ascii', 'replace')
    cursor = 0
    for witness in witnesses:
        require(raw.count(witness) == 1 and (pos := raw.find(witness, cursor)) >= cursor, 'wrong menu or driver: '+witness)
        cursor = pos+len(witness)
    require('MARKER ARMED:' not in raw and 'DARWINBOOT: ARM64 va=' not in raw and 'Exiting boot services' not in raw,
            'unexpected transfer before manual selection')


def rehearse(work, overlay, witnesses=MENU_WITNESSES):
    usb = work/'synthetic'
    paths = {'EFI/BOOT/BOOTAA64.EFI': MODULES/'UniXNU.efi',
             'EFI/UniXNU/Payloads/CpuFeatures.efi': ROOT/'build/cpu-features-efi/p0.efi'}
    require([sha(p) for p in paths.values()] == [FALLBACK_SHA, CPU_SHA], 'wrong reference fallback or CPU probe')
    shutil.copytree(overlay, usb)
    for rel, src in paths.items():
        dest = usb/rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dest)
    qemu, _ = firmware()
    cmd = tcg_args(work, True, 1024)
    require(cmd[0] == qemu or Path(cmd[0]) == Path(qemu), 'wrong QEMU for synthetic ESP')
    try:
        proc = subprocess.run(cmd, cwd=work, stdin=subprocess.DEVNULL, capture_output=True, timeout=20)
        raise ValueError(f'guest exited before the menu hold deadline: {proc.returncode}')
    except subprocess.TimeoutExpired as stop:
        data = stop.stdout or b''
    (work/'menu-serial.log').write_bytes(data)
    observe_menu(data, witnesses)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('genfw', type=Path)
    args = parser.parse_args()
    genfw = args.genfw.resolve(strict=True)
    require(os.geteuid() != 0 and sha(genfw) == GENFW_SHA, 'pinned local GenFw required')
    os.umask(0o077)
    work = Path(tempfile.mkdtemp(prefix='gic-field-bundle-', dir=ROOT/'build'))
    print(work, flush=True)
    overlay = work/'overlay'
    uni = overlay/'EFI/UniXNU'
    payloads = uni/'Payloads'
    payloads.mkdir(parents=True)
    inspect_adt(PRIOR/'simd-marker.macho.adt')
    require(sha(PRIOR/'unixnu.simd.toml') == PRIOR_MENU, 'prior menu bytes changed')
    with tempfile.TemporaryDirectory() as other:
        other = Path(other)
        convert(genfw, PRIOR/'SimdMarker.dll', other/'control.efi')
        require(sha(other/'control.efi') == SIMD_EFI, 'GenFw does not reproduce the reference field driver')
        require(marker_live.build(work, gic=True) == marker_live.build(other, gic=True), 'driver rebuild differs')
        final = work/'GicMarker.efi'
        convert(genfw, work/'GicMarker.dll', final)
        convert(genfw, other/'GicMarker.dll', other/'GicMarker.efi')
        require(sha(final) == sha(other/'GicMarker.efi') and sha(work/'marker.macho') == GIC_MARKER_SHA and
                final.read_bytes().count((work/'marker.macho').read_bytes()) == 1, 'final driver/payload mismatch')
        shutil.copyfile(final, payloads/final.name)
    shutil.copyfile(work/'marker.macho', payloads/'gic-marker.macho')
    shutil.copyfile(PRIOR/'simd-marker.macho.adt', payloads/'gic-marker.macho.adt')
    (uni/'unixnu.toml').write_text(menu((PRIOR/'unixnu.simd.toml').read_text()))
    shutil.copyfile(PRIOR/'unixnu.simd.toml', work/'unixnu.before-gic.toml')
    rehearse(work, overlay)
    report = {'scope': 'Local host-only overlay; synthetic TCG manual menu, no payload launch',
              'files': {str(p.relative_to(overlay)): sha(p) for p in sorted(overlay.rglob('*')) if p.is_file()},
              'prior_menu_sha256': PRIOR_MENU, 'rollback': 'unixnu.before-gic.toml',
              'menu_witnesses': MENU_WITNESSES, 'usb_staged': False, 'field_runtime': False}
    (work/'verified.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
