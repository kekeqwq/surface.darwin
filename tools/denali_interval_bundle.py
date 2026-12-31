"""Build and rehearse the S048 interval release locally. Never opens removable media."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

import denali_counts_bundle as previous
import denali_counts_usb as archive
import denali_interval as interval
import denali_interval_control as control
import denali_interval_layout as layout
import denali_interval_loader as loader
import denali_interval_pins as pins
import denali_interval_tcg as tcg
import denali_timer_clear_active_usb as usb
from denali_interval_loader import DRIVER, old
from r0 import require, sha
from sources import ROOT

EARLY = tcg.FIELD/'ledger-interval-s7ebrj4n'
EARLY_PIN = 'fc31231a465d176090475c2af017c1811482b826ce8dda66164313b41cc010a7'
WINDOW = tcg.WINDOW/'ledger-interval-79j4kumv'
WINDOW_PIN = '41f8839066f39073db9ed7585f553e25a02f84ca49eafd968051947edb1721f9'
CONTROL = ROOT/'build/interval-control-nc7fkkxn'
CONTROL_PIN = '06dc33efe52a13d272f6450e8de50dd52af236d5c3eedf93de21d599ede8e1a7'
LOADER = 'bd7e1c6612ed5828c42e5df3f492651f8f715f7d843cd4d526793c76b1298b30'
RAW = 'a4f4227d8589e9c11f30b44c122e8fd3ad763998900bcd9bacb04f0643d29ee7'
EFI = '747ff482f3c3d7c66b2c7b0ecf0a30c6be621bbd2e552403a93bc0d07f4bd959'
SWITCH = usb.MenuSwitch('lock-interval', 125)
PAYLOAD = previous.PAYLOAD
STEM = 'lock-interval.macho'
TITLE = 'Denali XNU lockdown interval - terminal test'
WITNESSES = tuple(w.replace(previous.DRIVER, DRIVER) for w in previous.WITNESSES)
FILES = {usb.ACTIVE, PAYLOAD+DRIVER, PAYLOAD+STEM, PAYLOAD+STEM+'.adt', PAYLOAD+STEM+'.trustcache'}


def baseline():
    path = archive.WORK/'usb-readback.json'
    require(sha(path) == interval.live.RECEIPT, 'expected recorded S048 baseline')
    receipt = json.loads(path.read_bytes())
    records = receipt['read_only_remount_sha256']
    require(receipt['whole_bytes'] == usb.SIZE and receipt['volume_uuid'] == usb.UUID and receipt['ejected'] is True and
            len(records) == SWITCH.prior_count and records[usb.ACTIVE] == sha(archive.WORK/'overlay'/usb.ACTIVE) and
            records[PAYLOAD+previous.STEM] == previous.pins.IMAGE and
            records[PAYLOAD+previous.STEM+'.trustcache'] == layout.STOCK and
            set(records) & (FILES | {SWITCH.pending, SWITCH.backup}) == {usb.ACTIVE}, 'wrong previous inventory')
    return records


def menu():
    baseline()
    src = (archive.WORK/'overlay'/usb.ACTIVE).read_text()
    require(src == previous.menu(), 'other previous menu')
    for a, b in ((previous.DRIVER, DRIVER), (previous.STEM, STEM), ('id = "cache-counts"', 'id = "lock-interval"'),
                 (previous.TITLE, TITLE)):
        src = interval.one(src, a, b)
    cfg = tomllib.loads(src)
    require(cfg['boot'] == {'timeout': -1, 'default': 'cpu-features'} and cfg['kits'] == {'autoload': False} and
            cfg['driver'] == [{'path': 'Payloads/'+DRIVER}] and [e['id'] for e in cfg['entry']] ==
            ['lock-interval', 'cpu-features'] and cfg['entry'][0]['args'] == 'window-auto=0' and
            cfg['entry'][0]['path'] == 'Payloads/'+STEM and cfg['entry'][0]['title'] == TITLE and
            cfg['entry'][0]['confirm'] == 'Exit UEFI for a single-CPU diagnostic. Manual power off required. Continue?',
            'unexpected menu or automatic transfer')
    return src


def gates():
    for folder, pin in ((EARLY, EARLY_PIN), (WINDOW, WINDOW_PIN), (CONTROL, CONTROL_PIN)):
        require(tcg.cal.private(folder) and sha(folder/'verified.json') == pin, 'wrong interval gate')
    result = json.loads((CONTROL/'verified.json').read_bytes())
    for name, decoder in (('counts', control.baseline.verify), ('interval', control.verify)):
        for twin in ('a', 'b'):
            path = CONTROL/(twin+'-'+name)
            uart = path.with_suffix('.uart')
            require(sha(path.with_suffix('.elf')) == result[name]['elf'] and sha(uart) == result[name]['uart'] and
                    decoder(uart.read_bytes()) == result[name]['cases'], 'wrong EL1 results')
    early = tcg.verify(EARLY, replay=True)
    win = tcg.verify(WINDOW, replay=True)
    require(early['image'] == pins.IMAGE != win['image'] == layout.WIN_IMAGE and
            early['qemu_pid'] != win['qemu_pid'] and early['normalized_efi'] | {tcg.KEY: win['image']} == win['normalized_efi']
            and early['capture']['frame.ppm'] == '175f7ba453424e365ecb7ab1def95aaa90fd4df1354101e0361f46341db7561f'
            and win['verified_pixels'] == 16384 and win['interval']['steps'] == [48, *interval.STEPS, 49] and
            win['interval']['s49_return_pc_seen'] is False and win['interval']['lock_return_pc_seen'] is True,
            'different guests or incomplete execution')


def qualify():
    require(os.geteuid() and shutil.disk_usage(ROOT).free > 12 << 30, 'non-root and 12 GiB free required')
    interval.qualify()
    boundary = layout.verify()
    gates()
    return boundary


def manifest(work, files, boundary):
    return {'builds': [w.name for w in layout.FIELDS], 'narrow_builds': [w.name for w in layout.WINDOWS],
            'files': files, 'prior_receipt': interval.live.RECEIPT, 'prior_live': interval.LIVE,
            'early_vm': EARLY_PIN, 'window': WINDOW_PIN, 'control': CONTROL_PIN, 'layout': boundary,
            'raw': RAW, 'loader_source': LOADER, 'menu_log': sha(work/'menu-serial.log'),
            'usb_staged': False, 'field_runtime': False, 'install_ready': False, 'erase_authorized': False}


def check_files(work, files):
    overlay = work/'overlay'
    require(set(files) == FILES and files[PAYLOAD+DRIVER] == sha(work/DRIVER) == EFI and
            files[PAYLOAD+STEM] == pins.IMAGE and files[PAYLOAD+STEM+'.trustcache'] == layout.STOCK and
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
    require(tcg.cal.private(work) and work.parent == ROOT/'build', 'private work only')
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
        require(len(result) == 130 and result == old_files | files | {SWITCH.backup: before[usb.ACTIVE]} and
                (root/SWITCH.backup).read_bytes() == menu_bytes and not (root/SWITCH.pending).exists(), 'rehearsal drift')


def build():
    boundary = qualify()
    require(shutil.disk_usage(ROOT).free > (12 << 30)+(400 << 20), 'additional packaging space required')
    recipe = loader.source()
    work = Path(tempfile.mkdtemp(prefix='lock-interval-bundle-', dir=ROOT/'build'))
    print('work:', work, flush=True)
    require(loader.link(work, *recipe) == (LOADER, RAW, EFI), 'wrong generated EFI')
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        require(loader.link(Path(tmp), *recipe) == (LOADER, RAW, EFI), 'different second EFI build')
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
            sha(dest/STEM) == sha(image) == pins.IMAGE, 'wrong local copy')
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
    print('offline menu and 125 to 130 rehearsal only:', sha(work/'verified.json'))


if __name__ == '__main__':
    require(len(sys.argv) == 1, 'fixed offline release only')
    os.umask(0o077)
    build()
