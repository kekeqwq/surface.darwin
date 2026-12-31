"""Build the PPI27 clear-active overlay after traced W1C controls; never writes a device."""
import argparse
import json
import os
from pathlib import Path
import shutil
import tempfile
import tomllib

import denali_gic_field_bundle as gic
import denali_timer_clear_tcg as tcg
import marker_live
from marker_rehearsal import CLEAR_ACTIVE_MARKER_SHA
from r0 import require, sha
from sources import ROOT

TITLE = 'Denali CPU0 PPI27 clear-active v2 - terminal test'
LOCAL_GENFW = 'e7be589f85db32ec1e12219eed2cac302aa89abc5eeabc99d4fc44e72e642b5a'
PREVIOUS = ROOT/'build/timer-probe-bundle-ualcoaxp/overlay/EFI/UniXNU'
PRIOR_MENU = 'f37f5a4b282b0018405c8acf2c9ba1ef8c986be4b3d9694abafc70fec076c9d5'
WITNESSES = tuple(w.replace('GicMarker.efi', 'ClearActiveMarker.efi') for w in gic.MENU_WITNESSES)


def menu(prior):
    cfg = tomllib.loads(prior)
    require(cfg['boot'] == {'timeout': -1, 'default': 'cpu-features'} and
            cfg['driver'] == [{'path': 'Payloads/ClearMarker.efi'}] and cfg['kits'] == {'autoload': False} and
            len(cfg['entry']) == 2 and cfg['entry'][1]['id'] == 'cpu-features' and
            cfg['entry'][0]['id'] == 'timer-clear' and cfg['entry'][0]['args'] == 'window-auto=0' and
            bool(cfg['entry'][0]['confirm']), 'unexpected probe menu contract')
    patched = (prior.replace('ClearMarker.efi', 'ClearActiveMarker.efi').replace('timer-clear', 'timer-clear-active')
               .replace('Denali CPU0 PPI27 clear - terminal test', TITLE))
    updated = tomllib.loads(patched)
    cfg['driver'][0]['path'] = 'Payloads/ClearActiveMarker.efi'
    cfg['entry'][0].update(id='timer-clear-active', title=TITLE, path='Payloads/timer-clear-active.macho')
    require(updated == cfg, 'unexpected probe menu change')
    return patched


def verify_capture(capture):
    tcg.verify_capture(capture, clear_active=True)


def build_driver(work, genfw, driver, marker_sha, **variant):
    """Rebuild twice and bind the same reviewed page to the converted EFI driver."""
    require(os.geteuid() != 0 and sha(genfw) in (LOCAL_GENFW, gic.GENFW_SHA), 'pinned non-root GenFw required')
    with tempfile.TemporaryDirectory() as other:
        other = Path(other)
        gic.convert(genfw, gic.PRIOR/'SimdMarker.dll', other/'control.efi')
        require(sha(other/'control.efi') == gic.SIMD_EFI, 'GenFw does not reproduce the reference field driver')
        require(marker_live.build(work, **variant) == marker_live.build(other, **variant), 'raw driver rebuild differs')
        final = work/(driver+'.efi')
        for directory in (work, other):
            gic.convert(genfw, directory/(driver+'.dll'), directory/final.name)
        payload = (work/'marker.macho').read_bytes()
        require(sha(final) == sha(other/final.name) and sha(work/'marker.macho') == marker_sha and
                final.read_bytes().count(payload) == 1, 'driver/payload mismatch')
    return final


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('genfw', type=Path)
    parser.add_argument('capture', type=Path)
    args = parser.parse_args()
    genfw = args.genfw.resolve(strict=True)
    require(os.geteuid() != 0 and sha(genfw) in (LOCAL_GENFW, gic.GENFW_SHA), 'pinned non-root GenFw required')
    capture = args.capture.resolve(strict=True)
    verify_capture(capture)
    os.umask(0o077)
    work = Path(tempfile.mkdtemp(prefix='timer-clear-active-v2-bundle-', dir=ROOT/'build'))
    print(work, flush=True)
    overlay = work/'overlay'
    uni = overlay/'EFI/UniXNU'
    payloads = uni/'Payloads'
    payloads.mkdir(parents=True)
    adt = PREVIOUS/'Payloads/timer-clear.macho.adt'
    gic.inspect_adt(adt)
    require(sha(PREVIOUS/'unixnu.toml') == PRIOR_MENU, 'prior clear menu bytes changed')
    final = build_driver(work, genfw, 'ClearActiveMarker', CLEAR_ACTIVE_MARKER_SHA,
                         wake=True, clear=True, clear_active=True)
    shutil.copyfile(final, payloads/final.name)
    shutil.copyfile(work/'marker.macho', payloads/'timer-clear-active.macho')
    shutil.copyfile(adt, payloads/'timer-clear-active.macho.adt')
    (uni/'unixnu.toml').write_text(menu((PREVIOUS/'unixnu.toml').read_text()))
    shutil.copyfile(PREVIOUS/'unixnu.toml', work/'unixnu.before-clear-active.toml')
    gic.rehearse(work, overlay, WITNESSES)
    report = {'scope': 'Local overlay, TCG menu only; no physical controls or physical disk writes during packaging',
              'files': {str(f.relative_to(overlay)): sha(f) for f in sorted(overlay.rglob('*')) if f.is_file()},
              'tcg_capture': str(capture.relative_to(ROOT)), 'tcg_sha256': sha(capture/'verified.json'),
              'prior_menu_sha256': PRIOR_MENU, 'genfw_sha256': sha(genfw),
              'rollback': 'unixnu.before-clear-active.toml', 'menu_witnesses': WITNESSES,
              'usb_staged': False, 'field_runtime': False}
    (work/'verified.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
