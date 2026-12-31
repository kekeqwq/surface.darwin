"""Rehearse a manual, menu-only change with the previous field binaries. No removable media."""
import json
import os
import shutil
import sys
import tempfile
import tomllib
from pathlib import Path

import denali_protection_bundle as previous
import denali_protection_live as live
import denali_protection_usb as release
from denali_protection_bundle import old, one, tcg, usb
from r0 import require, sha
from sources import ROOT

LIVE = 'ac157d7f5b67179ac942e2928a5fadb374597d34a4a2d86b09bd7b6485f19a82'
TITLE = 'Denali XNU hint off - terminal test'
ARGS = 'window-auto=0 use_contiguous_hint=0'
SWITCH = usb.MenuSwitch('hint-off', 135)
FILES = {usb.ACTIVE}


def baseline():
    doc = ROOT/'evidence/denali-protection-live.json'
    require(sha(doc) == LIVE and json.loads(doc.read_bytes()) == live.verify(), 'different S130 frame')
    before = live.baseline()
    require(len(before) == SWITCH.prior_count and not {SWITCH.pending, SWITCH.backup}.intersection(before) and
            before[usb.ACTIVE] == sha(release.WORK/'overlay'/usb.ACTIVE) and
            before['EFI/BOOT/BOOTAA64.EFI'] == old.gic.FALLBACK_SHA and
            before[previous.PAYLOAD+'CpuFeatures.efi'] == old.gic.CPU_SHA, 'different field fallback or inventory')
    return before


def menu():
    src = (release.WORK/'overlay'/usb.ACTIVE).read_text()
    require(src == previous.menu(), 'different menu')
    original = tomllib.loads(src)
    out = one(src, previous.TITLE, TITLE)
    out = one(out, 'args = "window-auto=0"', 'args = "'+ARGS+'"')
    first = original['entry'][0]
    first.update(title=TITLE, args=ARGS)
    require(tomllib.loads(out) == original and first['id'] == 'protection-split' and
            original['boot'] == {'timeout': -1, 'default': 'cpu-features'} and
            original['kits'] == {'autoload': False} and first['path'] == 'Payloads/'+previous.STEM,
            'unexpected config change')
    return out


def overlay_files():
    return {usb.ACTIVE: tcg.span.digest(menu().encode())}


def rehearsal(work, before, files):
    # Rehearse the exact backup/write/rename steps with the real menu and named stand-ins for old files.
    require(work.parent == ROOT/'build' and tcg.cal.private(work) and files == overlay_files(),
            'private rehearsal only')
    original = (release.WORK/'overlay'/usb.ACTIVE).read_bytes()
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        root = Path(tmp)
        placeholders = {}
        for key in before:
            path = root/key
            require(path.is_relative_to(root) and '..' not in path.parts, 'invalid prior inventory')
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open('xb') as f:
                f.write(original if key == usb.ACTIVE else key.encode('ascii'))
            placeholders[key] = sha(path)
        after = usb.stage(root, root.stat().st_dev, work/'overlay', placeholders, files, original, SWITCH)
        require(len(after) == 136 and after == placeholders | files | {SWITCH.backup: before[usb.ACTIVE]} and
                (root/SWITCH.backup).read_bytes() == original and not os.path.lexists(root/SWITCH.pending),
                'rollback rehearsal failed')


def check_files(work, before):
    require(work.parent == ROOT/'build' and tcg.cal.private(work), 'expected private menu')
    files = overlay_files()
    overlay = work/'overlay'
    require({str(p.relative_to(overlay)) for p in overlay.rglob('*') if p.is_file()} == FILES and
            (overlay/usb.ACTIVE).read_text() == menu(), 'not menu-only')
    usb.verify(overlay, files, overlay.stat().st_dev)
    tree = work/'synthetic'
    wanted = previous.FILES | {'EFI/BOOT/BOOTAA64.EFI', previous.PAYLOAD+'CpuFeatures.efi'}
    require({str(p.relative_to(tree)) for p in tree.rglob('*') if p.is_file()} == wanted, 'other EFI rehearsal')
    usb.verify(tree, {k: before[k] for k in wanted} | files, tree.stat().st_dev)
    log = (work/'menu-serial.log').read_bytes()
    old.gic.observe_menu(log, previous.WITNESSES)
    require(b'XNU ENTRY:' not in log and b'XNU ENTRY ARMED:' not in log, 'automatic entry')
    return files


def prepare():
    require(os.geteuid() and shutil.disk_usage(ROOT).free > (12 << 30)+(380 << 20), 'host space')
    before = baseline()
    work = Path(tempfile.mkdtemp(prefix='hint-menu-', dir=ROOT/'build'))
    print('menu:', work.name, flush=True)
    dest = work/'overlay'/usb.ACTIVE
    dest.parent.mkdir(parents=True)
    with dest.open('x') as f:
        f.write(menu())
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        local = Path(tmp)
        for rel in previous.FILES:
            target = local/rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(dest if rel == usb.ACTIVE else release.WORK/'overlay'/rel, target)
        old.gic.rehearse(work, local, previous.WITNESSES)
    files = check_files(work, before)
    rehearsal(work, before, files)
    print('manual menu:', files, sha(work/'menu-serial.log'), flush=True)
    return work


if __name__ == '__main__':
    os.umask(0o077)
    require(len(sys.argv) == 1, 'fixed local rehearsal only')
    prepare()
