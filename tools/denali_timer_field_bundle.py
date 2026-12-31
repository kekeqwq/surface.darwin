"""Prepare the single-core Denali timer-line overlay locally. Never writes a device."""
import argparse
import json
import os
from pathlib import Path
import shutil
import tempfile
import tomllib

import denali_gic_field_bundle as gic
import denali_timer_marker_tcg as tcg
import marker_live
from marker_rehearsal import TIMER_MARKER_SHA
from r0 import require, sha
from sources import ROOT

TITLE = 'Denali CPU0 timer line - terminal test'
PREVIOUS = ROOT/'build/gic-field-bundle-9t3rccpz/overlay/EFI/UniXNU'
PRIOR_MENU = '06965b04e8b9a07d6812dfaaba3e0dd9d483f2acc6b6dd7c55978a0824643d5a'
WITNESSES = tuple(w.replace('GicMarker.efi', 'TimerMarker.efi') for w in gic.MENU_WITNESSES)


def menu(prior):
    cfg = tomllib.loads(prior)
    require(cfg['boot'] == {'timeout': -1, 'default': 'cpu-features'} and
            cfg['driver'] == [{'path': 'Payloads/GicMarker.efi'}] and cfg['kits'] == {'autoload': False} and
            len(cfg['entry']) == 2 and cfg['entry'][1]['id'] == 'cpu-features' and
            cfg['entry'][0]['id'] == 'gic-marker' and cfg['entry'][0]['args'] == 'window-auto=0' and
            bool(cfg['entry'][0]['confirm']), 'unexpected GIC menu contract')
    patched = (prior.replace('GicMarker.efi', 'TimerMarker.efi').replace('gic-marker', 'timer-marker')
               .replace(gic.TITLE, TITLE))
    updated = tomllib.loads(patched)
    cfg['driver'][0]['path'] = 'Payloads/TimerMarker.efi'
    cfg['entry'][0].update(id='timer-marker', title=TITLE, path='Payloads/timer-marker.macho')
    require(updated == cfg, 'unexpected timer menu change')
    return patched


def verify_capture(capture):
    require(capture.parent == ROOT/'build' and capture.name.startswith('timer-marker-tcg-') and
            capture.stat().st_uid == os.geteuid() and capture.stat().st_mode & 0o777 == 0o700,
            'expected a private timer marker TCG capture')
    verified = json.loads((capture/'verified.json').read_text())
    require(set(verified) == set(tcg.COLORS), 'missing terminal TCG variants')
    for state in tcg.COLORS:
        for suffix in ('', '-repeat') if state in ('normal', 'pre', 'post', 'cleanup') else ('',):
            run = capture/(state+suffix)
            frame = run/'frame.raw'
            require(sha(run/'survey.elf') == verified[state]['elf_sha256'] and
                    sha(frame) == verified[state]['frame_sha256'], f'{state}: capture drift')
            tcg.verify_frame(frame.read_bytes(), state)
            tcg.verify_trace((run/'qemu.log').read_bytes(), state)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('genfw', type=Path)
    parser.add_argument('capture', type=Path)
    args = parser.parse_args()
    genfw = args.genfw.resolve(strict=True)
    require(os.geteuid() != 0 and sha(genfw) == gic.GENFW_SHA, 'pinned local GenFw required')
    capture = args.capture.resolve(strict=True)
    verify_capture(capture)
    os.umask(0o077)
    work = Path(tempfile.mkdtemp(prefix='timer-field-bundle-', dir=ROOT/'build'))
    print(work, flush=True)
    overlay = work/'overlay'
    uni = overlay/'EFI/UniXNU'
    payloads = uni/'Payloads'
    payloads.mkdir(parents=True)
    adt = PREVIOUS/'Payloads/gic-marker.macho.adt'
    gic.inspect_adt(adt)
    require(sha(PREVIOUS/'unixnu.toml') == PRIOR_MENU, 'prior GIC menu bytes changed')
    live = json.loads((ROOT/'evidence/denali-gic-field-live.json').read_text())
    require([int(item['value'], 16) >> 32 for item in live['reads'][1:]] == [0, 0x100] and
            int(live['reads'][1]['address'], 16) == 0x17080008, 'missing CPU0 redistributor live witness')
    with tempfile.TemporaryDirectory() as other:
        other = Path(other)
        gic.convert(genfw, gic.PRIOR/'SimdMarker.dll', other/'control.efi')
        require(sha(other/'control.efi') == gic.SIMD_EFI, 'GenFw control mismatch')
        require(marker_live.build(work, timer=True) == marker_live.build(other, timer=True), 'raw driver rebuild differs')
        final = work/'TimerMarker.efi'
        gic.convert(genfw, work/'TimerMarker.dll', final)
        gic.convert(genfw, other/'TimerMarker.dll', other/final.name)
        payload = (work/'marker.macho').read_bytes()
        require(sha(final) == sha(other/final.name) and sha(work/'marker.macho') == TIMER_MARKER_SHA and
                final.read_bytes().count(payload) == 1, 'driver/payload mismatch')
        shutil.copyfile(final, payloads/final.name)
    shutil.copyfile(work/'marker.macho', payloads/'timer-marker.macho')
    shutil.copyfile(adt, payloads/'timer-marker.macho.adt')
    (uni/'unixnu.toml').write_text(menu((PREVIOUS/'unixnu.toml').read_text()))
    shutil.copyfile(PREVIOUS/'unixnu.toml', work/'unixnu.before-timer.toml')
    gic.rehearse(work, overlay, WITNESSES)
    report = {'scope': 'Local overlay, TCG menu only; no physical controls or physical disk writes during packaging',
              'files': {str(f.relative_to(overlay)): sha(f) for f in sorted(overlay.rglob('*')) if f.is_file()},
              'tcg_capture': str(capture.relative_to(ROOT)), 'prior_menu_sha256': PRIOR_MENU,
              'rollback': 'unixnu.before-timer.toml', 'menu_witnesses': WITNESSES,
              'usb_staged': False, 'field_runtime': False}
    (work/'verified.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
