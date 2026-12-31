"""Offline field root-loop candidate stopping before root registration. No volume discovery or removable writes."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

import denali_gic_id_receipt as receipt
import denali_gic_id_usb as archive
import denali_prematch_bundle as previous
import denali_prematch_evidence as template_bundle
import denali_root_loop_gate as gate
import denali_root_loop_layout as linked
import denali_root_loop_tcg as tcg
import denali_root_loop_verify as audit
import denali_root_loop_wide_verify as display
from denali_interval_bundle import PAYLOAD, layout, loader, old, usb
from denali_protection import one
from r0 import require, sha
from sources import ROOT

DRIVER = gate.DRIVER
STEM = 'root-loop.macho'
TITLE = 'Denali XNU root loop - terminal test'
SWITCH = usb.MenuSwitch('root-loop', 150)
WITNESSES = tuple(w.replace(previous.DRIVER, DRIVER) for w in previous.WITNESSES)
FILES = {usb.ACTIVE, PAYLOAD+DRIVER, PAYLOAD+STEM, PAYLOAD+STEM+'.adt', PAYLOAD+STEM+'.trustcache'}
USB = '4a5ba122f761d66ee6c8b9eb54330b72bc75d5f17f3c87ea86b11b6d05cc5b66'
RECEIPT = '5feee8401a1cdf7e1085285be5f443bc89a58f56c55c06f908df96110fb1dab8'
CONTROL = 'b28c4d9443c614f9f3828805d06667e30686ea609460738c77b3a9031c2fa45c'


def source():
    template = template_bundle.WORK/'DarwinBoot.c'
    before, image = map(layout.fileset, (previous.tcg.FIELD, tcg.FIELD))
    require(sha(template) == previous.LOADER and sha(before) == previous.tcg.IMAGE and sha(image) == tcg.IMAGE and
            sha(old.GENFW) == old.LOCAL_GENFW, 'wrong loader or input')
    a, b = before.read_bytes(), image.read_bytes()
    old.live.shared.validate_layout(b[:0x19a000], platform=True)
    mapped = tcg.symbols(tcg.FIELD, linked.NAMES)
    linked.paths(b, a, mapped)
    code, prev = linked.entry(b, a)
    checks = linked.bodies(b, mapped)
    orig = previous.linked.bodies(a, previous.tcg.symbols(previous.tcg.FIELD, previous.linked.NAMES))
    old_blocks, blocks = loader.bodies(a, orig), loader.bodies(b, checks)
    require(len(old_blocks) == 61 and len(blocks) == 67 and blocks[14].count(bytes.fromhex('ffdeffe7')) == 1,
            'different field comparisons')
    src = one(template.read_text(), loader.comparisons(old_blocks, orig), '/* ROOT_LOOP_COMPARISONS */')
    src = one(gate.relocate(src), '/* ROOT_LOOP_COMPARISONS */', loader.comparisons(blocks, checks))
    src = one(src, loader.array('FirstCpuCode', prev), loader.array('FirstCpuCode', code))
    src = one(src, 'XNU PREMATCH: terminal', 'XNU ROOT LOOP: terminal')
    require(src.count('STATIC CONST UINT8 VmBody') == src.count('sizeof (VmBody') == 67 and
            src.count('->ExitBootServices') == src.count('denali_marker_dispatch (') == 1 and
            src.count('XNU ENTRY: M within 30s') == src.count('MarkerConfirmed (') == 1 and
            '0x529431c' not in src and src.count('0x52952f4') == 1 and src.count('0x4b9c5d8') == 2 and
            '0x4b93488' not in src and src.count('0x4b94488') == 3 and
            src.count('TreeSize != 11592 ||') == src.count('TrustCacheOffset != 10344 ||') == 1,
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

LOADER = 'd45a28a62b3cd3ffd58d91d22b915606b87e016136d0c1719177540e62a553ef'
RAW = 'b944a63e61d9fef5a3c18627c9a2564835aedd29fb3834fe2ee1351adbf61d24'
EFI = '951eeea716c8f7f922244a4c1a0b19b54d7a5a13555ea6e872d236dda7c2f103'
WIDE = 'f40605a1db462b948c639851227e89b5a534d8838b1539251576fe34504d1326'


def menu():
    src = (template_bundle.WORK/'overlay'/usb.ACTIVE).read_text()
    require(src == previous.menu(), 'other previous menu')
    for a, b in ((previous.DRIVER, DRIVER), (previous.STEM, STEM), ('id = "pre-match"', 'id = "root-loop"'),
                 (previous.TITLE, TITLE)):
        src = one(src, a, b)
    cfg = tomllib.loads(src)
    require(cfg['boot'] == {'timeout': -1, 'default': 'cpu-features'} and cfg['kits'] == {'autoload': False} and
            cfg['driver'] == [{'path': 'Payloads/'+DRIVER}] and [e['id'] for e in cfg['entry']] ==
            ['root-loop', 'cpu-features'] and cfg['entry'][0]['args'] == 'window-auto=0' and
            cfg['entry'][0]['path'] == 'Payloads/'+STEM and cfg['entry'][0]['title'] == TITLE and
            cfg['entry'][0]['confirm'] == 'Exit UEFI for a single-CPU diagnostic. Manual power off required. Continue?',
            'unexpected menu or automatic transfer')
    return src


def qualify():
    require(os.geteuid() and shutil.disk_usage(ROOT).free > 10 << 30, 'non-root and 10 GiB free required')
    boundary = linked.verify() | {'efi_host_gate': gate.host()}
    require(sha(audit.EVIDENCE) == CONTROL == display.CONTROL and sha(display.EVIDENCE) == WIDE and
            json.loads(audit.EVIDENCE.read_bytes()) == audit.verify() and
            json.loads(display.EVIDENCE.read_bytes()) == display.verify(), 'changed diagnostic controls')
    require(len({tcg.IMAGE, tcg.WIN_IMAGE, display.wide.IMAGE}) == 3 and boundary['field'] == tcg.IMAGE and
            boundary['stop']['terminal_stages'] == {'null': 139, 'non_null': 140} and
            boundary['stop']['root_registration_reachable'] is False, 'invalid build separation')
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
            (work/gate.GATE.name).read_text() == gate.gate() and sha(work/'VmDisplay.dll') == RAW and sha(work/'DarwinBoot.c') == LOADER and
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
        require(len(result) == 155 and result == old_files | files | {SWITCH.backup: before[usb.ACTIVE]} and
                (root/SWITCH.backup).read_bytes() == menu_bytes and not (root/SWITCH.pending).exists(), 'rehearsal drift')


def build():
    boundary = qualify()
    require(shutil.disk_usage(ROOT).free > (12 << 30)+(400 << 20), 'additional packaging space required')
    recipe = source()
    work = Path(tempfile.mkdtemp(prefix='root-loop-bundle-', dir=ROOT/'build'))
    print('work:', work, flush=True)
    require(gate.link(work, *recipe) == (LOADER, RAW, EFI), 'wrong generated EFI')
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        require(gate.link(Path(tmp), *recipe) == (LOADER, RAW, EFI), 'different second EFI build')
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
    print('offline menu and 150 to 155 rehearsal only:', sha(work/'verified.json'))


if __name__ == '__main__':
    require(len(sys.argv) == 1, 'fixed offline release only')
    os.umask(0o077)
    build()
