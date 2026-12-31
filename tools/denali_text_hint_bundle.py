"""Manual single-CPU terminal test. Bind the original 55 bodies plus the complete changed initializer."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

import denali_hint_menu as last_menu
import denali_hint_usb as archive
import denali_protection_bundle as previous
import denali_text_hint_tcg as tcg
from denali_interval_bundle import (
    CONTROL_PIN,
    PAYLOAD,
    control,
    layout,
    loader,
    old,
    usb,
)
from denali_text_hint import LIVE, live, one, prior
from r0 import require, sha
from sources import ROOT

DRIVER = 'TextHint.efi'
STEM = 'text-hint.macho'
TITLE = 'Denali XNU text hint - terminal test'
SWITCH = usb.MenuSwitch('text-hint', 136)
WITNESSES = tuple(w.replace(previous.DRIVER, DRIVER) for w in previous.WITNESSES)
FILES = {usb.ACTIVE, PAYLOAD+DRIVER, PAYLOAD+STEM, PAYLOAD+STEM+'.adt', PAYLOAD+STEM+'.trustcache'}


def source():
    template = last_menu.release.WORK/'DarwinBoot.c'
    before, image = map(layout.fileset, (prior.FIELD, tcg.FIELD))
    require(sha(template) == previous.LOADER and sha(before) == prior.IMAGE and sha(image) == tcg.IMAGE and
            sha(old.GENFW) == old.LOCAL_GENFW, 'wrong loader or input')
    a, b = before.read_bytes(), image.read_bytes()
    old.live.shared.validate_layout(b[:0x19a000], platform=True)
    code = b[loader.FIRST:loader.FIRST+1644]
    require(code == a[loader.FIRST:loader.FIRST+1644] and len(tcg.CHECKS) == 56, 'other entry')
    old_blocks, blocks = loader.bodies(a, prior.CHECKS), loader.bodies(b, tcg.CHECKS)
    require(blocks[:-1] == old_blocks and tcg.CHECKS[-1] == tcg.INIT, 'different field comparisons')
    src = one(template.read_text(), loader.comparisons(old_blocks, prior.CHECKS),
              loader.comparisons(blocks, tcg.CHECKS))
    src = one(src, 'XNU PROTECTION: terminal', 'XNU TEXT HINT: terminal')
    require(src.count('STATIC CONST UINT8 VmBody') == src.count('sizeof (VmBody') == 56 and
            src.count('->ExitBootServices') == src.count('denali_marker_dispatch (') == 1 and
            src.count('XNU ENTRY: M within 30s') == src.count('MarkerConfirmed (') == 1, 'manual gate drift')
    return src, code, blocks


def baseline():
    before = live.baseline()
    require(len(before) == SWITCH.prior_count and before[usb.ACTIVE] == sha(archive.WORK/'overlay'/usb.ACTIVE)
            and set(before) & (FILES | {SWITCH.backup, SWITCH.pending}) == {usb.ACTIVE} and
            before['EFI/BOOT/BOOTAA64.EFI'] == old.gic.FALLBACK_SHA and
            before[PAYLOAD+'CpuFeatures.efi'] == old.gic.CPU_SHA, 'other inventory')
    return before


EARLY = tcg.FIELD/'ledger-text-hint-kgvjh6rk'
EARLY_PIN = '35c86d563766e6793856ef1e052cd9401d4e1c8bb445415f5315a5ad63862029'
CONTROLS = previous.CONTROLS
LOADER = '1bc77a526ebed237729358d01e78fb521fba5f7277e5c41f27d399dfcaa06815'
RAW = 'b444520e5ed81a174b7092f59ad8a21d686d843c9bf42be5f66ff96c3935e586'
EFI = '28669b3b7f8cda7e5a738939a4a500c51b9d65344c1a55c69bd13361f574e24a'


def menu():
    src = (archive.WORK/'overlay'/usb.ACTIVE).read_text()
    require(src == last_menu.menu(), 'other previous menu')
    for a, b in ((previous.DRIVER, DRIVER), (previous.STEM, STEM), ('id = "protection-split"', 'id = "text-hint"'),
                 (last_menu.TITLE, TITLE), (last_menu.ARGS, 'window-auto=0')):
        src = one(src, a, b)
    cfg = tomllib.loads(src)
    require(cfg['boot'] == {'timeout': -1, 'default': 'cpu-features'} and cfg['kits'] == {'autoload': False} and
            cfg['driver'] == [{'path': 'Payloads/'+DRIVER}] and [e['id'] for e in cfg['entry']] ==
            ['text-hint', 'cpu-features'] and cfg['entry'][0]['args'] == 'window-auto=0' and
            cfg['entry'][0]['path'] == 'Payloads/'+STEM and cfg['entry'][0]['title'] == TITLE and
            cfg['entry'][0]['confirm'] == 'Exit UEFI for a single-CPU diagnostic. Manual power off required. Continue?',
            'unexpected menu or automatic transfer')
    return src


def gates():
    for folder, pin in ((EARLY, EARLY_PIN), (CONTROLS, CONTROL_PIN)):
        require(prior.cal.private(folder) and sha(folder/'verified.json') == pin, 'wrong gate')
    result = json.loads((CONTROLS/'verified.json').read_bytes())
    for name, decoder in (('counts', control.baseline.verify), ('interval', control.verify)):
        for twin in ('a', 'b'):
            path = CONTROLS/(twin+'-'+name)
            uart = path.with_suffix('.uart')
            require(sha(path.with_suffix('.elf')) == result[name]['elf'] and sha(uart) == result[name]['uart'] and
                    decoder(uart.read_bytes()) == result[name]['cases'], 'wrong EL1 results')
    early = tcg.verify(EARLY, replay=True)
    walk = json.loads(tcg.review.EVIDENCE.read_bytes())
    require(walk == tcg.review.verify() and early['image'] == tcg.IMAGE != walk['local_twins']
            and early['capture']['frame.ppm'] == '175f7ba453424e365ecb7ab1def95aaa90fd4df1354101e0361f46341db7561f'
            and len(walk['guests']) == 3 and all(v['s049_stop'] and v['verified_pixels'] == 16384 for v in
            walk['guests'].values()), 'different guests or incomplete execution')


def qualify():
    require(os.geteuid() and shutil.disk_usage(ROOT).free > 12 << 30, 'non-root and 12 GiB free required')
    boundary = tcg.qualify()
    gates()
    return boundary


def manifest(work, files, boundary):
    return {'builds': [w.name for w in tcg.FIELDS], 'narrow_builds': [w.name for w in tcg.review.TWINS],
            'files': files, 'prior_receipt': live.RECEIPT, 'prior_live': LIVE,
            'early_vm': EARLY_PIN, 'walk': tcg.WALK, 'control': CONTROL_PIN, 'layout': boundary,
            'raw': RAW, 'loader_source': LOADER, 'menu_log': sha(work/'menu-serial.log'),
            'usb_staged': False, 'field_runtime': False, 'install_ready': False, 'erase_authorized': False}


def check_files(work, files):
    overlay = work/'overlay'
    require(set(files) == FILES and files[PAYLOAD+DRIVER] == sha(work/DRIVER) == EFI and
            files[PAYLOAD+STEM] == tcg.IMAGE and files[PAYLOAD+STEM+'.trustcache'] == layout.STOCK and
            sha(work/'VmDisplay.dll') == RAW and sha(work/'DarwinBoot.c') == LOADER and
            (overlay/usb.ACTIVE).read_text() == menu() and
            {str(p.relative_to(overlay)) for p in overlay.rglob('*') if p.is_file()} == FILES, 'field inputs drift')
    old.fixed_tree((overlay/PAYLOAD/(STEM+'.adt')).read_bytes())
    for folder in (overlay, work/'synthetic'):
        usb.verify(folder, files, folder.stat().st_dev)
    log = (work/'menu-serial.log').read_bytes()
    old.gic.observe_menu(log, WITNESSES)
    require(b'XNU ENTRY:' not in log and b'XNU ENTRY ARMED:' not in log, 'automatic transfer')


def rehearsal(work, files):
    # Only the old menu and the new overlay are real. No pathname from the host or attached media is accepted.
    require(prior.cal.private(work) and work.parent == ROOT/'build', 'private work only')
    before = baseline()
    menu_bytes = (archive.WORK/'overlay'/usb.ACTIVE).read_bytes()
    with tempfile.TemporaryDirectory(dir=work) as temp:
        root = Path(temp)
        old_files = {}
        for key in before:
            path = root/key
            require(path.is_relative_to(root) and '..' not in path.parts, 'bad rehearsal path')
            path.parent.mkdir(exist_ok=True, parents=True)
            with path.open('xb') as f:
                f.write(menu_bytes if key == usb.ACTIVE else key.encode('ascii'))
            old_files[key] = sha(path)
        result = usb.stage(root, root.stat().st_dev, work/'overlay', old_files, files, menu_bytes, SWITCH)
        require(len(result) == 141 and result == old_files | files | {SWITCH.backup: before[usb.ACTIVE]} and
                (root/SWITCH.backup).read_bytes() == menu_bytes and not (root/SWITCH.pending).exists(), 'rehearsal drift')


def build():
    boundary = qualify()
    require(shutil.disk_usage(ROOT).free > (12 << 30)+(400 << 20), 'additional packaging space required')
    recipe = source()
    work = Path(tempfile.mkdtemp(prefix='text-hint-bundle-', dir=ROOT/'build'))
    print('work:', work, flush=True)
    require(loader.link(work, *recipe) == (LOADER, RAW, EFI), 'wrong generated EFI')
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        require(loader.link(Path(tmp), *recipe) == (LOADER, RAW, EFI), 'different second EFI build')
    (work/loader.DRIVER).rename(work/DRIVER)
    overlay = work/'overlay'
    dest = overlay/PAYLOAD
    dest.mkdir(parents=True)
    (overlay/usb.ACTIVE).write_text(menu())
    image = layout.fileset(tcg.FIELD)
    shutil.copyfile(work/DRIVER, dest/DRIVER)
    # Newly created private candidate only. Never replace a prior build or a USB file.
    require(not os.path.lexists(dest/STEM) and image.stat().st_dev == dest.stat().st_dev, 'other local volume')
    subprocess.run(['/bin/cp', '-c', image, dest/STEM], timeout=20, check=True)
    require(not image.samefile(dest/STEM) and (dest/STEM).stat().st_nlink == 1 and
            sha(dest/STEM) == sha(image) == tcg.IMAGE, 'wrong local copy')
    shutil.copyfile(image.with_name('kernel.macho.trustcache'), dest/(STEM+'.trustcache'))
    tree = old.method.tree(old.live.bounds.field_adt(old.ORIGINAL.read_bytes(), os.urandom(256)))
    old.fixed_tree(tree)
    (dest/(STEM+'.adt')).write_bytes(tree)
    files = {k: sha(overlay/k) for k in sorted(FILES)}
    old.gic.rehearse(work, overlay, WITNESSES)
    check_files(work, files)
    rehearsal(work, files)
    with (work/'verified.json').open('x') as f:
        f.write(json.dumps(manifest(work, files, boundary), indent=2)+'\n')
    print('offline menu and 136 to 141 rehearsal only:', sha(work/'verified.json'))


if __name__ == '__main__':
    require(len(sys.argv) == 1, 'fixed offline release only')
    os.umask(0o077)
    build()
