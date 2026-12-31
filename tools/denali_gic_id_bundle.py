"""Qualify an offline synthetic read-only GIC ID page and an explicit two-step manual EFI menu."""
import json
import os
import shutil
import sys
import tempfile
import tomllib
from pathlib import Path

import denali_gic_field_bundle as gic
import denali_gic_id as survey
import denali_gic_id_tcg as tcg
import denali_prematch_live as live
import marker_live as marker
from denali_prematch_bundle import PAYLOAD, usb
from denali_timer_clear_bundle import LOCAL_GENFW
from marker_rehearsal import GIC_MARKER_SHA
from r0 import require, sha
from sources import ROOT

CONTROL = ROOT/'build/gic-id-tcg-083js_w3'
TCG = '648e44071596a7f312b4d336fdef30b59bae708c49a3c7efb74bbf6a8cf67da5'
LIVE = '3eb05826a636fe2688b4d0b3a9906548e862ed24abdf908e2a85b969f7e19829'
ARMCPU = '86f42bbc9daaa7e155f7290f0ad61a2152bc4b96959983b8b5ede23eb5604455'
GENFW = ROOT/'build/GenFw-local'
BASE = ROOT/'build/gic-field-bundle-9t3rccpz'
ADT = BASE/'overlay'/PAYLOAD/'gic-marker.macho.adt'
ORIGINAL = '8c10ac4de442eb971530a4d1a73be0840a031d746082a8803c0bb1161729474d'
ORIGINAL_SRC = 'b2342329773c1bb6aa442fcc9d02fe6e4c0593498fc6107bdaac1d3a7e752f7a'
ORIGINAL_RAW = 'd578bd1e5a2d1a8a42ec4af9c5554673d81c33db535b7a449339a1462bdcbcb7'
BEFORE = 'Expected: top-left checkerboard and 3 GIC readout rows.'
AFTER = 'Expected: top-left checkerboard and 2 GIC readout rows.'
LOADER = '45ef33fe55c62818a8c98cd0adb84b118d37fae4f2ac53f28b54ddabdd387e09'
RAW = '394662b8b0fdbb10376af1ebb3792d711e41c5a0763f99fc51c211d00485153d'
EFI = '25003a34ba3329a927a580507b99bb88d239c55593fb41385dcb6bbb849258c2'
DRIVER = 'GicId.efi'
STEM = 'gic-id.macho'
TITLE = 'Denali GIC ID - read-only terminal test'
SWITCH = usb.MenuSwitch('gic-id', 146)
FILES = {usb.ACTIVE, PAYLOAD+DRIVER, PAYLOAD+STEM, PAYLOAD+STEM+'.adt'}
WITNESSES = tuple(w.replace('GicMarker.efi', DRIVER) for w in gic.MENU_WITNESSES)


def baseline():
    prior = live.deploy.WORK/'usb-readback.json'
    require(sha(live.receipt.OUTPUT) == live.USB and sha(prior) == live.RECEIPT and sha(live.OUTPUT) == LIVE,
            'expected the pre-match field receipt and S137')
    saved = json.loads(prior.read_bytes())
    old = saved['read_only_remount_sha256']
    require(len(old) == SWITCH.prior_count and saved['volume_uuid'] == usb.UUID and
            saved['whole_bytes'] == usb.SIZE and saved['ejected'] is True and
            old[usb.ACTIVE] == sha(live.deploy.WORK/'overlay'/usb.ACTIVE) and
            old[PAYLOAD+'GicMarker.efi'] == ORIGINAL and old[PAYLOAD+'gic-marker.macho'] == GIC_MARKER_SHA and
            old[PAYLOAD+'gic-marker.macho.adt'] == gic.ADT_SHA and old[PAYLOAD+live.bundle.STEM] == live.bundle.tcg.IMAGE and
            set(old) & (FILES | {SWITCH.pending, SWITCH.backup, PAYLOAD+STEM+'.trustcache'}) == {usb.ACTIVE},
            'unexpected previous inventory or path collision')
    return old


def menu():
    old = (live.deploy.WORK/'overlay'/usb.ACTIVE).read_text()
    src = old
    for a, b in ((live.bundle.DRIVER, DRIVER), (live.bundle.TITLE, TITLE), ('id = "pre-match"', 'id = "gic-id"'),
                 (live.bundle.STEM, STEM), ('Exit UEFI for a single-CPU diagnostic. Manual power off required. Continue?',
                  'Exit UEFI for a read-only GIC survey. Manual power off required. Continue?')):
        src = marker.replace(src, a, b)
    cfg = tomllib.loads(src)
    require(cfg['boot'] == {'timeout': -1, 'default': 'cpu-features'} and cfg['kits'] == {'autoload': False} and
            cfg['driver'] == [{'path': 'Payloads/'+DRIVER}] and len(cfg['entry']) == 2 and
            cfg['entry'][0] == {'id': 'gic-id', 'title': TITLE, 'type': 'xnu', 'path': 'Payloads/'+STEM,
                                'args': 'window-auto=0',
                                'confirm': 'Exit UEFI for a read-only GIC survey. Manual power off required. Continue?'} and
            cfg['entry'][1] == tomllib.loads(old)['entry'][1], 'wrong survey menu')
    return src


def controls():
    cpu = ROOT/'evidence/denali-armcpu-gic-tcg.json'
    require(sha(cpu) == ARMCPU and sha(CONTROL/'verified.json') == TCG and sha(GENFW) == LOCAL_GENFW, 'input drift')
    linked = json.loads(cpu.read_bytes())['static']
    require(int(linked['version_address_if_mapped'], 16) == survey.ADDR[0] and
            int(linked['field_dist'], 16) == survey.ADDR[1] and linked['required_mask_and_value'] == ['0xf0', '0x30'],
            'different ArmCpu version read')
    verified = tcg.review(CONTROL)
    require(verified == json.loads((CONTROL/'verified.json').read_bytes()) and verified['guest_runs'] == 30,
            'different control matrix')
    gic.inspect_adt(ADT)
    return verified


def compare_driver(driver, page):
    ref = (BASE/'GicMarker.efi').read_bytes()
    original = (BASE/'marker.macho').read_bytes()
    require(survey.digest(ref) == ORIGINAL and survey.digest(original) == GIC_MARKER_SHA and
            survey.digest(page) == survey.FIELD and survey.digest(driver) == EFI, 'wrong EFI or page')
    for a, b in ((original, page), (BEFORE.encode('utf-16le'), AFTER.encode('utf-16le'))):
        require(ref.count(a) == driver.count(b) == 1 and len(a) == len(b), 'ambiguous field contents')
        driver = driver.replace(b, a)
    require(ref == driver and 'MARKER LIVE: M within 30s'.encode('utf-16le') in ref,
            'changes beyond expected payload and one display character')


def compile_driver(dest):
    ref, new = dest/'ref', dest/'new'
    ref.mkdir(parents=True)
    new.mkdir()
    require(marker.build(ref, gic=True) == ORIGINAL_RAW and sha(ref/'DarwinBoot.c') == ORIGINAL_SRC and
            sha(ref/'marker.macho') == GIC_MARKER_SHA, 'prior source no longer reproducible')
    gic.convert(GENFW, ref/'GicMarker.dll', ref/'GicMarker.efi')
    require(sha(ref/'GicMarker.efi') == ORIGINAL, 'old EFI did not reproduce')
    page = survey.assemble(dest/'field', tcg=False)
    original = (ref/'marker.macho').read_bytes()
    src = marker.replace((ref/'DarwinBoot.c').read_text(), ','.join(map(str, original)), ','.join(map(str, page)))
    source = new/'DarwinBoot.c'
    source.write_text(marker.replace(src, BEFORE, AFTER))
    require(sha(source) == LOADER, 'driver source drift')
    _, make, flags, includes = marker.shadow.build_inputs()
    entry = marker.shadow.MODULE/'OUTPUT/Entry.obj'
    require(sha(entry) == marker.ENTRY, 'unverified transfer object')
    pe = new/'GicMarker.dll'
    raw, layout, _ = marker.shadow.link_driver(pe, source, make, flags, includes,
        ['-DDENALI_FIELD_HEAD=1', '-DDENALI_FIELD_TAIL=1'],
        [ROOT/'probe/denali_marker_gate.c', ROOT/'probe/denali_marker_dispatch.c'], [entry])
    require(sha(pe) == RAW and all(name in layout for name in ('denali_marker_gate', 'denali_marker_dispatch',
            'DarwinEnter')) and 'SimulatedLeave' not in layout and raw.count(page) == 1, 'wrong transfer path')
    final = new/'GicMarker.efi'
    gic.convert(GENFW, pe, final)
    compare_driver(final.read_bytes(), page)
    return final.read_bytes(), page


def check_files(work, files):
    overlay = work/'overlay'
    require(set(files) == FILES == {str(p.relative_to(overlay)) for p in overlay.rglob('*') if p.is_file()} and
            files[PAYLOAD+STEM] == survey.FIELD and files[PAYLOAD+DRIVER] == EFI and
            files[PAYLOAD+STEM+'.adt'] == gic.ADT_SHA and (overlay/usb.ACTIVE).read_text() == menu(),
            'unexpected overlay contents')
    usb.verify(overlay, files, overlay.stat().st_dev)
    for n in (0, 1):
        path = work/f'twin-{n}'
        require(sha(path/'new/DarwinBoot.c') == LOADER and sha(path/'new/GicMarker.dll') == RAW and
                sha(path/'ref/GicMarker.efi') == ORIGINAL, 'other build')
        compare_driver((path/'new/GicMarker.efi').read_bytes(), (path/'field/marker.macho').read_bytes())
    gic.inspect_adt(overlay/PAYLOAD/(STEM+'.adt'))
    gic.observe_menu((work/'menu-serial.log').read_bytes(), WITNESSES)


def rehearsal(work, files):
    before = baseline()
    require(live.bundle.tcg.cal.private(work) and work.parent == ROOT/'build', 'private local directory only')
    old = (live.deploy.WORK/'overlay'/usb.ACTIVE).read_bytes()
    with tempfile.TemporaryDirectory(dir=work) as folder:
        root = Path(folder)
        hashes = {}
        for name in before:
            path = root/name
            require(path.is_relative_to(root) and '..' not in path.parts, 'unexpected old path')
            path.parent.mkdir(exist_ok=True, parents=True)
            with path.open('xb') as f:
                f.write(old if name == usb.ACTIVE else name.encode('ascii'))
            hashes[name] = sha(path)
        result = usb.stage(root, root.stat().st_dev, work/'overlay', hashes, files, old, SWITCH)
        require(len(result) == 150 and result == hashes | files | {SWITCH.backup: before[usb.ACTIVE]} and
                (root/SWITCH.backup).read_bytes() == old and not (root/SWITCH.pending).exists(), 'bad rehearsal')


def manifest(work, files):
    return {'files': files, 'manual_entry': TITLE, 'default': 'cpu-features', 'timeout_ms': -1, 'auto_load': False,
            'second_key': 'M', 'prior_observation_sha256': LIVE, 'prior_usb_sha256': live.USB,
            'prior_receipt_sha256': live.RECEIPT, 'menu_log_sha256': sha(work/'menu-serial.log'),
            'baseline_driver': ORIGINAL, 'driver_source_sha256': LOADER, 'raw_driver_sha256': RAW,
            'two_builds': True, 'tcg': TCG, 'armcpu': ARMCPU,
            'reads': [{'name': name, 'address': hex(address), 'width': 4} for name, address in
                      zip(survey.NAMES, survey.ADDR, strict=True)], 'gic_writes': 0, 'xnu_loaded': False,
            'rehearsal': {'before': 146, 'after': 150, 'old_non_menu': 'placeholders', 'backup': SWITCH.backup},
            'hardware_execution': False, 'internal_storage_access': False, 'install_ready': False}


def main():
    require(len(sys.argv) == 1 and os.geteuid(), 'non-root offline only')
    os.umask(0o077)
    baseline()
    controls()
    work = Path(tempfile.mkdtemp(prefix='gic-id-bundle-', dir=ROOT/'build'))
    print(work, flush=True)
    first, second = (compile_driver(work/f'twin-{n}') for n in (0, 1))
    require(first == second, 'non-reproducible EFI or marker')
    overlay = work/'overlay'
    (overlay/PAYLOAD).mkdir(parents=True)
    (overlay/usb.ACTIVE).write_text(menu())
    (overlay/PAYLOAD/DRIVER).write_bytes(first[0])
    (overlay/PAYLOAD/STEM).write_bytes(first[1])
    shutil.copyfile(ADT, overlay/PAYLOAD/(STEM+'.adt'))
    files = {k: sha(overlay/k) for k in sorted(FILES)}
    print('Rehearsing a synthetic manual menu', flush=True)
    gic.rehearse(work, overlay, WITNESSES)
    check_files(work, files)
    rehearsal(work, files)
    path = work/'verified.json'
    with path.open('x') as f:
        json.dump(manifest(work, files), f, indent=2)
        f.write('\n')
    print('Verified local bundle', sha(path), flush=True)


if __name__ == '__main__':
    main()
