"""Prepare the read-only PPI27 precondition overlay locally. Never writes a device."""
import argparse
import json
import os
from pathlib import Path
import shutil
import tempfile
import tomllib

import denali_gic_field_bundle as gic
import denali_timer_preflight_tcg as tcg
import marker_live
from marker_rehearsal import WAKE_MARKER_SHA
from r0 import require, sha
from sources import ROOT

TITLE = 'Denali CPU0 PPI27 wake - terminal test'
PREVIOUS = ROOT/'build/timer-probe-bundle-x_x297js/overlay/EFI/UniXNU'
PRIOR_MENU = 'ea8da0511bece1cad76c3d40da8720a1b84deb717b2853d5c953fb0e9d2e1c0f'
WITNESSES = tuple(w.replace('GicMarker.efi', 'WakeMarker.efi') for w in gic.MENU_WITNESSES)


def menu(prior):
    cfg = tomllib.loads(prior)
    require(cfg['boot'] == {'timeout': -1, 'default': 'cpu-features'} and
            cfg['driver'] == [{'path': 'Payloads/ProbeMarker.efi'}] and cfg['kits'] == {'autoload': False} and
            len(cfg['entry']) == 2 and cfg['entry'][1]['id'] == 'cpu-features' and
            cfg['entry'][0]['id'] == 'timer-probe' and cfg['entry'][0]['args'] == 'window-auto=0' and
            bool(cfg['entry'][0]['confirm']), 'unexpected probe menu contract')
    patched = (prior.replace('ProbeMarker.efi', 'WakeMarker.efi').replace('timer-probe', 'timer-wake')
               .replace('Denali CPU0 PPI27 precondition - terminal test', TITLE))
    updated = tomllib.loads(patched)
    cfg['driver'][0]['path'] = 'Payloads/WakeMarker.efi'
    cfg['entry'][0].update(id='timer-wake', title=TITLE, path='Payloads/timer-wake.macho')
    require(updated == cfg, 'unexpected probe menu change')
    return patched


def verify_capture(capture):
    require(capture.parent == ROOT/'build' and capture.name.startswith('timer-wake-tcg-') and
            capture.stat().st_uid == os.geteuid() and capture.stat().st_mode & 0o777 == 0o700,
            'expected a private wake TCG capture')
    verified = json.loads((capture/'verified.json').read_text())
    require(set(verified) == {'waker'}, 'missing wake TCG variant')
    run = capture/'waker'
    require(sha(run/'survey.elf') == verified['waker']['elf_sha256'] and
            sha(run/'frame.raw') == verified['waker']['frame_sha256'], 'waker: capture drift')
    tcg.verify_frame((run/'frame.raw').read_bytes(), 'quiescent')
    tcg.verify_trace((run/'qemu.log').read_bytes(), 'quiescent')


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('genfw', type=Path)
    parser.add_argument('capture', type=Path)
    args = parser.parse_args()
    genfw = args.genfw.resolve(strict=True)
    require(os.geteuid() != 0, 'non-root local GenFw required')
    capture = args.capture.resolve(strict=True)
    verify_capture(capture)
    os.umask(0o077)
    work = Path(tempfile.mkdtemp(prefix='timer-probe-bundle-', dir=ROOT/'build'))
    print(work, flush=True)
    overlay = work/'overlay'
    uni = overlay/'EFI/UniXNU'
    payloads = uni/'Payloads'
    payloads.mkdir(parents=True)
    adt = PREVIOUS/'Payloads/timer-probe.macho.adt'
    gic.inspect_adt(adt)
    require(sha(PREVIOUS/'unixnu.toml') == PRIOR_MENU, 'prior probe menu bytes changed')
    with tempfile.TemporaryDirectory() as other:
        other = Path(other)
        gic.convert(genfw, gic.PRIOR/'SimdMarker.dll', other/'control.efi')
        require(sha(other/'control.efi') == gic.SIMD_EFI, 'GenFw does not reproduce the reference field driver')
        require(marker_live.build(work, wake=True) == marker_live.build(other, wake=True),
                'raw driver rebuild differs')
        final = work/'WakeMarker.efi'
        gic.convert(genfw, work/'WakeMarker.dll', final)
        gic.convert(genfw, other/'WakeMarker.dll', other/final.name)
        payload = (work/'marker.macho').read_bytes()
        require(sha(final) == sha(other/final.name) and sha(work/'marker.macho') == WAKE_MARKER_SHA and
                final.read_bytes().count(payload) == 1, 'driver/payload mismatch')
        shutil.copyfile(final, payloads/final.name)
    shutil.copyfile(work/'marker.macho', payloads/'timer-wake.macho')
    shutil.copyfile(adt, payloads/'timer-wake.macho.adt')
    (uni/'unixnu.toml').write_text(menu((PREVIOUS/'unixnu.toml').read_text()))
    shutil.copyfile(PREVIOUS/'unixnu.toml', work/'unixnu.before-wake.toml')
    gic.rehearse(work, overlay, WITNESSES)
    report = {'scope': 'Local overlay, TCG menu only; no physical controls or physical disk writes during packaging',
              'files': {str(f.relative_to(overlay)): sha(f) for f in sorted(overlay.rglob('*')) if f.is_file()},
              'tcg_capture': str(capture.relative_to(ROOT)), 'prior_menu_sha256': PRIOR_MENU,
              'rollback': 'unixnu.before-wake.toml', 'menu_witnesses': WITNESSES,
              'usb_staged': False, 'field_runtime': False}
    (work/'verified.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
