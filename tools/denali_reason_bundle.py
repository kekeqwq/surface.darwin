"""Build and rehearse the exact single-CPU panic reason menu against a private FAT. No media access."""
import json
import os
import re
import shutil
import sys
import tempfile
import tomllib
from pathlib import Path

import denali_ec0_field as field
import denali_entry_live as driver
import denali_gic_field_bundle as gic
import denali_reason_control as control
import denali_request_live as observation
import denali_request_usb as previous_field
import denali_timer_clear_active_usb as usb
import denali_vm_live as live
from denali_timer_clear_active_bundle import LOCAL_GENFW
from denali_vm_tcg import REASON_IMAGE, REASON_PCS, pixels, span
from r0 import require, sha
from sources import ROOT

BUILDS = ('denali-reason-u221wcgl', 'denali-reason-pl_hkgqt')
RUN = ROOT/'build/reason-vm-tcg-w6jrve6n'
ORIGINAL = ROOT/'build/c2-dry-f_e41byx/c2.macho.adt'
PRIOR = previous_field.WORK
CONTROL = ROOT/'build/panic-reason-control-146eik09'
CONTROL_PIN = '660783024efe7f495b0bd8859fdab7d33715aa48cb03fe70d7e1ed6e0263c5ed'
RECEIPT = '74f6767cfbdb375338355a85ce0aead63d99c93cf03bc510e73e51bf2562d50e'
GENFW = ROOT/'build/GenFw-local'
PAYLOAD = 'EFI/UniXNU/Payloads/'
STEM = 'panic-reason.macho'
DRIVER = 'PanicReason.efi'
FILES = {usb.ACTIVE, PAYLOAD+DRIVER, PAYLOAD+STEM, PAYLOAD+STEM+'.adt', PAYLOAD+STEM+'.trustcache'}
WITNESSES = (*gic.MENU_WITNESSES[:2], gic.MENU_WITNESSES[2].replace('GicMarker.efi', DRIVER), gic.MENU_WITNESSES[3])


def previous():
    receipt = PRIOR/'usb-readback.json'
    require(sha(receipt) == RECEIPT, 'unexpected request receipt')
    r = json.loads(receipt.read_bytes())
    old = r['read_only_remount_sha256']
    require(r['volume_uuid'] == usb.UUID and r['whole_bytes'] == usb.SIZE and r['ejected'] is True and
            len(old) == 105 and FILES & set(old) == {usb.ACTIVE} and old['EFI/BOOT/BOOTAA64.EFI'] == gic.FALLBACK_SHA and
            old[PAYLOAD+'CpuFeatures.efi'] == gic.CPU_SHA and old[PAYLOAD+'vmsplit.macho.trustcache'] == span.CACHE and
            sha(PRIOR/'overlay'/usb.ACTIVE) == old[usb.ACTIVE], 'wrong prior menu or USB baseline')
    return old


def menu():
    previous()
    src = (PRIOR/'overlay'/usb.ACTIVE).read_text()
    cfg = tomllib.loads(src)
    require(cfg['boot'] == {'timeout': -1, 'default': 'cpu-features'} and cfg['kits'] == {'autoload': False} and
            cfg['driver'] == [{'path': 'Payloads/DebugRequest.efi'}] and
            [e['id'] for e in cfg['entry']] == ['debug-request', 'cpu-features'], 'unexpected prior menu')
    result = src[:src.index('[[driver]]')]+'''[[driver]]
path = "Payloads/PanicReason.efi"
[[entry]]
id = "panic-reason"
title = "Denali XNU panic reason - terminal test"
type = "xnu"
path = "Payloads/panic-reason.macho"
args = "window-auto=0"
confirm = "Exit UEFI for a single-CPU diagnostic. Manual power off required. Continue?"

'''+src[src.rindex('[[entry]]'):]
    new = tomllib.loads(result)
    require(new['entry'][1:] == cfg['entry'][1:] and new['entry'][0]['args'] == 'window-auto=0' and
            new['driver'] == [{'path': 'Payloads/'+DRIVER}] and new['entry'][0]['path'] == 'Payloads/'+STEM,
            'wrong diagnostic menu')
    return result


def qualify():
    require(sha(CONTROL/'verified.json') == CONTROL_PIN and observation.verify()['format'] == '%s',
            'missing observer controls or predecessor')
    result = json.loads((CONTROL/'verified.json').read_text())
    for stem in ('a', 'b'):
        require(sha(CONTROL/(stem+'.elf')) == result['elf'] and
                control.verify((CONTROL/(stem+'.uart')).read_bytes()) == result['cases'], 'control drift')
    paths = [ROOT/'build'/b/(field.PROFILE+'-fileset/kernel.macho') for b in BUILDS]
    require(all(sha(p) == REASON_IMAGE and sha(p.with_name('kernel.macho.trustcache')) == span.CACHE for p in paths) and
            sha(RUN/'synthetic/EFI/UniXNU/Payloads/kernel.macho') == REASON_IMAGE and
            sha(RUN/'trace.log') == '5c1ea86bda76469dfcf71c234b9b3b4ba1cc2b5373c7f0351000023d3046469b' and
            sha(RUN/'frame.ppm') == '175f7ba453424e365ecb7ab1def95aaa90fd4df1354101e0361f46341db7561f' and
            tuple(int(s, 16) for s in re.findall(rb'\[[0-9a-f]+/([0-9a-f]+)/', (RUN/'trace.log').read_bytes())) == REASON_PCS and
            pixels((RUN/'frame.ppm').read_bytes(), split=True) == 'da8df351f16da6ebbb59a7d72c208287c61f5cd0401f1ba892451f94ae108084',
            'field build pair or VM gate mismatch')
    with paths[0].open('rb') as image:
        def at(offset, size):
            image.seek(offset)
            return image.read(size)
        live.shared.validate_layout(at(0, 0x19a000), platform=True)
        require(at(0x4b93488, 4) == bytes.fromhex('f5060014') and
                at(live.VM_TTB_OFFSET, 16) == live.VM_TTB_BYTES and
                at(REASON_PCS[-1]-span.VA, 12) == bytes.fromhex('9f3f03d55f2003d5ffffff17'), 'wrong early path')
        code = at(0x4b9505c, 1644)
        blocks = tuple(at(off, n) for off, n, _ in live.REASON_CHECKS)
    with (field.OLD.parent/(field.PROFILE+'-fileset/kernel.macho')).open('rb') as original:
        original.seek(0x4b9505c)
        old = original.read(1644)
    # Only ADD x30,x30,#lo12(arm_init) moved in the bootstrap path.
    require(old[108:112] == bytes.fromhex('de631a91') and code == old[:108]+bytes.fromhex('de533691')+old[112:] and
            code[104:108] == bytes.fromhex('fe3700d0') and live.REASON_CHECKS[0][0] == 0x5293d94,
            'unexpected first-CPU delta')
    require(blocks[14].count(bytes.fromhex('ffdeffe7')) == 1 and
            blocks[14][0x124:0x128] == bytes.fromhex('ffdeffe7'), 'original trap missing')
    with paths[0].open('rb') as updated, (PRIOR/'overlay'/previous_field.bundle.PAYLOAD/previous_field.bundle.STEM).open('rb') as original:
        for offset, length in ((0x4e8489, 3), (0x257e740, 0x2599c)):
            updated.seek(offset)
            original.seek(offset)
            require(updated.read(length) == original.read(length), 'observed text or component changed')
    return paths[0], code, blocks


def build():
    require(os.geteuid() and shutil.disk_usage(ROOT).free > 12 << 30 and sha(GENFW) == LOCAL_GENFW,
            'non-root, space and fixed GenFw required')
    os.umask(0o077)
    image, code, blocks = qualify()
    work = Path(tempfile.mkdtemp(prefix='panic-reason-bundle-', dir=ROOT/'build'))
    print(work, flush=True)
    overlay = work/'overlay'
    dest = overlay/PAYLOAD
    dest.mkdir(parents=True)
    (overlay/usb.ACTIVE).write_text(menu())
    flags = {'tables': True, 'mmu': True, 'rebase': blocks, 'vm_display': True, 'field_ec0': True}
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        check = Path(tmp)
        require(driver.build(work, code, **flags) == driver.build(check, code, **flags), 'driver link drift')
        for d in (work, check):
            gic.convert(GENFW, d/'VmDisplay.dll', d/DRIVER)
        require(sha(work/DRIVER) == sha(check/DRIVER), 'GenFw output drift')
    shutil.copyfile(work/DRIVER, dest/DRIVER)
    shutil.copyfile(image, dest/STEM)
    shutil.copyfile(image.with_name('kernel.macho.trustcache'), dest/(STEM+'.trustcache'))
    (dest/(STEM+'.adt')).write_bytes(live.bounds.field_adt(ORIGINAL.read_bytes(), os.urandom(256)))
    files = {k: sha(overlay/k) for k in sorted(FILES)}
    require(files[PAYLOAD+STEM] == REASON_IMAGE and files[PAYLOAD+STEM+'.trustcache'] == span.CACHE,
            'overlay drift')
    gic.rehearse(work, overlay, WITNESSES)
    usb.verify(overlay, files, overlay.stat().st_dev)
    summary = {'builds': BUILDS, 'capture': str(RUN.relative_to(ROOT)), 'files': files, 'prior': RECEIPT,
               'menu_log': sha(work/'menu-serial.log'), 'genfw': LOCAL_GENFW, 'raw': sha(work/'VmDisplay.dll'),
               'control': CONTROL_PIN, 'usb_staged': False, 'field_runtime': False, 'install_ready': False, 'erase_authorized': False}
    (work/'verified.json').write_text(json.dumps(summary, indent=2)+'\n')
    print('offline menu only:', sha(work/'verified.json'))


if __name__ == '__main__':
    require(len(sys.argv) == 1, 'fixed private build only')
    build()
