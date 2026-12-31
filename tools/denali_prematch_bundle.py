"""Offline field candidate stopping before general matching. No volume discovery or removable writes."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

import denali_prematch_layout as linked
import denali_prematch_tcg as tcg
import denali_prematch_verify as audit
import denali_prematch_wide_verify as display
import denali_text_hint_bundle as previous
import denali_text_hint_receipt as receipt
import denali_text_hint_usb as archive
from denali_interval_bundle import PAYLOAD, layout, loader, old, usb
from denali_protection import one
from r0 import require, sha
from sources import ROOT

DRIVER = 'PreMatch.efi'
STEM = 'pre-match.macho'
TITLE = 'Denali XNU pre-match - terminal test'
SWITCH = usb.MenuSwitch('pre-match', 141)
WITNESSES = tuple(w.replace(previous.DRIVER, DRIVER) for w in previous.WITNESSES)
FILES = {usb.ACTIVE, PAYLOAD+DRIVER, PAYLOAD+STEM, PAYLOAD+STEM+'.adt', PAYLOAD+STEM+'.trustcache'}
USB = '83fd8a98584c158c6fc3befaeeb4fe4f02a82daf7cb66f6415f176dbb177254b'
RECEIPT = '45b0261e0f850caa0433a18393e793ef19453129427c75eb62f8894514861a94'
CONTROL = 'cc63a53c52b94b6b23dd44f0f92142a1c2a236c05093cea5038c9fe2ac7066eb'


def source():
    template = archive.WORK/'DarwinBoot.c'
    before, image = map(layout.fileset, (previous.tcg.FIELD, tcg.FIELD))
    require(sha(template) == previous.LOADER and sha(before) == previous.tcg.IMAGE and sha(image) == tcg.IMAGE and
            sha(old.GENFW) == old.LOCAL_GENFW, 'wrong loader or input')
    a, b = before.read_bytes(), image.read_bytes()
    old.live.shared.validate_layout(b[:0x19a000], platform=True)
    mapped = tcg.symbols(tcg.FIELD, linked.NAMES)
    linked.paths(b, a, mapped)
    code, prev = linked.entry(b, a)
    checks = linked.bodies(b, mapped)
    old_blocks, blocks = loader.bodies(a, previous.tcg.CHECKS), loader.bodies(b, checks)
    require(len(old_blocks) == 56 and len(blocks) == 61 and blocks[14].count(bytes.fromhex('ffdeffe7')) == 1,
            'different field comparisons')
    src = one(template.read_text(), loader.comparisons(old_blocks, previous.tcg.CHECKS),
              loader.comparisons(blocks, checks))
    src = one(src, loader.array('FirstCpuCode', prev), loader.array('FirstCpuCode', code))
    src = one(src, 'XNU TEXT HINT: terminal', 'XNU PREMATCH: terminal')
    require(src.count('STATIC CONST UINT8 VmBody') == src.count('sizeof (VmBody') == 61 and
            src.count('->ExitBootServices') == src.count('denali_marker_dispatch (') == 1 and
            src.count('XNU ENTRY: M within 30s') == src.count('MarkerConfirmed (') == 1 and
            '0x529430c' not in src and src.count('0x529431c') == 1 and src.count('0x4b9b5d8') == 2,
            'manual gate or linked comparisons drift')
    return src, code, blocks


def baseline():
    raw = archive.WORK/'usb-readback.json'
    require(sha(receipt.OUTPUT) == USB and sha(raw) == RECEIPT and
            json.loads(receipt.OUTPUT.read_bytes()) == receipt.verify(), 'unverified prior receipt')
    before = json.loads(raw.read_bytes())['read_only_remount_sha256']
    require(len(before) == SWITCH.prior_count and before[usb.ACTIVE] == sha(archive.WORK/'overlay'/usb.ACTIVE)
            and set(before) & (FILES | {SWITCH.backup, SWITCH.pending}) == {usb.ACTIVE} and
            before['EFI/BOOT/BOOTAA64.EFI'] == old.gic.FALLBACK_SHA and
            before[PAYLOAD+'CpuFeatures.efi'] == old.gic.CPU_SHA, 'other inventory')
    return before

LOADER = '499d8a4ccf47e5afc1bd518aaf157ac714994e79ce665ebda7c40fa27b4f56c3'
RAW = 'f776fc2f8c40336db2420d59f299f8dcd5651506eb0b6d573e8c3f2025412050'
EFI = 'c361c2b36749dc0b62793c0e4771e9b061d409de09cba45b42882c7fa08f91d0'
WIDE = '79332525e1f8636a234c0ad546e13a6ada80597427fc747aa7d6a8bdca594723'


def menu():
    src = (archive.WORK/'overlay'/usb.ACTIVE).read_text()
    require(src == previous.menu(), 'other previous menu')
    for a, b in ((previous.DRIVER, DRIVER), (previous.STEM, STEM), ('id = "text-hint"', 'id = "pre-match"'),
                 (previous.TITLE, TITLE)):
        src = one(src, a, b)
    cfg = tomllib.loads(src)
    require(cfg['boot'] == {'timeout': -1, 'default': 'cpu-features'} and cfg['kits'] == {'autoload': False} and
            cfg['driver'] == [{'path': 'Payloads/'+DRIVER}] and [e['id'] for e in cfg['entry']] ==
            ['pre-match', 'cpu-features'] and cfg['entry'][0]['args'] == 'window-auto=0' and
            cfg['entry'][0]['path'] == 'Payloads/'+STEM and cfg['entry'][0]['title'] == TITLE and
            cfg['entry'][0]['confirm'] == 'Exit UEFI for a single-CPU diagnostic. Manual power off required. Continue?',
            'unexpected menu or automatic transfer')
    return src


def qualify():
    require(os.geteuid() and shutil.disk_usage(ROOT).free > 12 << 30, 'non-root and 12 GiB free required')
    boundary = linked.verify()
    require(sha(audit.EVIDENCE) == CONTROL == display.CONTROL and sha(display.EVIDENCE) == WIDE and
            json.loads(audit.EVIDENCE.read_bytes()) == audit.verify() and
            json.loads(display.EVIDENCE.read_bytes()) == display.verify(), 'changed diagnostic controls')
    require(len({tcg.IMAGE, tcg.WIN_IMAGE, display.wide.IMAGE}) == 3 and boundary['field'] == tcg.IMAGE and
            boundary['stop']['terminal_stage'] == 137, 'invalid build separation')
    return boundary


def manifest(work, files, boundary):
    return {'builds': [w.name for w in tcg.FIELDS], 'narrow_builds': [w.name for w in tcg.WINDOWS],
            'wide_builds': [w.name for w in display.wide.TWINS], 'files': files,
            'prior_receipt': RECEIPT, 'prior_usb': USB, 'narrow_and_early': CONTROL, 'wide': WIDE,
            'layout': boundary, 'raw': RAW, 'loader_source': LOADER, 'menu_log': sha(work/'menu-serial.log'),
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
        require(len(result) == 146 and result == old_files | files | {SWITCH.backup: before[usb.ACTIVE]} and
                (root/SWITCH.backup).read_bytes() == menu_bytes and not (root/SWITCH.pending).exists(), 'rehearsal drift')


def build():
    boundary = qualify()
    require(shutil.disk_usage(ROOT).free > (12 << 30)+(400 << 20), 'additional packaging space required')
    recipe = source()
    work = Path(tempfile.mkdtemp(prefix='prematch-bundle-', dir=ROOT/'build'))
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
    print('offline menu and 141 to 146 rehearsal only:', sha(work/'verified.json'))


if __name__ == '__main__':
    require(len(sys.argv) == 1, 'fixed offline release only')
    os.umask(0o077)
    build()
