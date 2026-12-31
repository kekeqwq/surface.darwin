"""Build and rehearse the exact single-CPU debugger request menu against a private FAT. No media access."""
import json
import os
import re
import shutil
import sys
import tempfile
import tomllib
from pathlib import Path

import denali_ec0_field as field
import denali_ec0_live as observation
import denali_ec0_usb as previous_field
import denali_entry_live as driver
import denali_gic_field_bundle as gic
import denali_request_control as control
import denali_timer_clear_active_usb as usb
import denali_vm_live as live
from denali_timer_clear_active_bundle import LOCAL_GENFW
from denali_vm_tcg import REQUEST_IMAGE, REQUEST_PCS, pixels, span
from r0 import require, sha
from sources import ROOT

BUILDS = ('denali-request-imtl53kj', 'denali-request-9_o1tj8r')
RUN = ROOT/'build/request-vm-tcg-nf4adaug'
ORIGINAL = ROOT/'build/c2-dry-f_e41byx/c2.macho.adt'
PRIOR = previous_field.WORK
CONTROL = ROOT/'build/debug-request-control-s06sl_mk'
CONTROL_PIN = '0a558b11e38fdba710628b33b543f2aaabd1997a7ab380972acc8ac810ff1444'
RECEIPT = 'cfd6b4e9a4ac260baec4c3fd082e153f899e4917e764a6168a31b26a277b8aad'
GENFW = ROOT/'build/GenFw-local'
PAYLOAD = 'EFI/UniXNU/Payloads/'
STEM = 'debug-request.macho'
DRIVER = 'DebugRequest.efi'
FILES = {usb.ACTIVE, PAYLOAD+DRIVER, PAYLOAD+STEM, PAYLOAD+STEM+'.adt', PAYLOAD+STEM+'.trustcache'}
WITNESSES = (*gic.MENU_WITNESSES[:2], gic.MENU_WITNESSES[2].replace('GicMarker.efi', DRIVER), gic.MENU_WITNESSES[3])


def previous():
    receipt = PRIOR/'usb-readback.json'
    require(sha(receipt) == RECEIPT, 'unexpected EC0 receipt')
    r = json.loads(receipt.read_bytes())
    old = r['read_only_remount_sha256']
    require(r['volume_uuid'] == usb.UUID and r['whole_bytes'] == usb.SIZE and r['ejected'] is True and
            len(old) == 100 and FILES & set(old) == {usb.ACTIVE} and old['EFI/BOOT/BOOTAA64.EFI'] == gic.FALLBACK_SHA and
            old[PAYLOAD+'CpuFeatures.efi'] == gic.CPU_SHA and old[PAYLOAD+'vmsplit.macho.trustcache'] == span.CACHE and
            sha(PRIOR/'overlay'/usb.ACTIVE) == old[usb.ACTIVE], 'wrong prior menu or USB baseline')
    return old


def menu():
    previous()
    src = (PRIOR/'overlay'/usb.ACTIVE).read_text()
    cfg = tomllib.loads(src)
    require(cfg['boot'] == {'timeout': -1, 'default': 'cpu-features'} and cfg['kits'] == {'autoload': False} and
            cfg['driver'] == [{'path': 'Payloads/Ec0Record.efi'}] and
            [e['id'] for e in cfg['entry']] == ['ec0-record', 'cpu-features'], 'unexpected prior menu')
    result = src[:src.index('[[driver]]')]+'''[[driver]]
path = "Payloads/DebugRequest.efi"
[[entry]]
id = "debug-request"
title = "Denali XNU debug request - terminal test"
type = "xnu"
path = "Payloads/debug-request.macho"
args = "window-auto=0"
confirm = "Exit UEFI for a single-CPU diagnostic. Manual power off required. Continue?"

'''+src[src.rindex('[[entry]]'):]
    new = tomllib.loads(result)
    require(new['entry'][1:] == cfg['entry'][1:] and new['entry'][0]['args'] == 'window-auto=0' and
            new['driver'] == [{'path': 'Payloads/'+DRIVER}] and new['entry'][0]['path'] == 'Payloads/'+STEM,
            'wrong diagnostic menu')
    return result


def qualify():
    require(sha(CONTROL/'verified.json') == CONTROL_PIN and observation.verify()['symbol'] == '_DebuggerTrapWithState',
            'missing observer controls or predecessor')
    result = json.loads((CONTROL/'verified.json').read_text())
    for stem in ('a', 'b'):
        require(sha(CONTROL/(stem+'.elf')) == result['elf'] and
                control.verify((CONTROL/(stem+'.uart')).read_bytes()) == result['cases'], 'control drift')
    paths = [ROOT/'build'/b/(field.PROFILE+'-fileset/kernel.macho') for b in BUILDS]
    require(all(sha(p) == REQUEST_IMAGE and sha(p.with_name('kernel.macho.trustcache')) == span.CACHE for p in paths) and
            sha(RUN/'synthetic/EFI/UniXNU/Payloads/kernel.macho') == REQUEST_IMAGE and
            sha(RUN/'trace.log') == 'a333e03257529e70851a6ee545da334bf05926a015f1403e283bb2b5e15c9425' and
            sha(RUN/'frame.ppm') == '175f7ba453424e365ecb7ab1def95aaa90fd4df1354101e0361f46341db7561f' and
            tuple(int(s, 16) for s in re.findall(rb'\[[0-9a-f]+/([0-9a-f]+)/', (RUN/'trace.log').read_bytes())) == REQUEST_PCS and
            pixels((RUN/'frame.ppm').read_bytes(), split=True) == 'da8df351f16da6ebbb59a7d72c208287c61f5cd0401f1ba892451f94ae108084',
            'field build pair or VM gate mismatch')
    with paths[0].open('rb') as image:
        def at(offset, size):
            image.seek(offset)
            return image.read(size)
        live.shared.validate_layout(at(0, 0x19a000), platform=True)
        require(at(0x4b93488, 4) == bytes.fromhex('f5060014') and
                at(live.VM_TTB_OFFSET, 16) == live.VM_TTB_BYTES and
                at(REQUEST_PCS[-1]-span.VA, 12) == bytes.fromhex('9f3f03d55f2003d5ffffff17'), 'wrong early path')
        code = at(0x4b9505c, 1644)
        blocks = tuple(at(off, n) for off, n, _ in live.REQUEST_CHECKS)
    with (field.OLD.parent/(field.PROFILE+'-fileset/kernel.macho')).open('rb') as original:
        original.seek(0x4b9505c)
        old = original.read(1644)
    # Only ADD x30,x30,#lo12(arm_init) moved in the bootstrap path.
    require(old[108:112] == bytes.fromhex('de631a91') and code == old[:108]+bytes.fromhex('de231b91')+old[112:] and
            code[104:108] == bytes.fromhex('fe3700d0') and live.REQUEST_CHECKS[0][0] == 0x52936c8,
            'unexpected first-CPU delta')
    require(blocks[-2].count(bytes.fromhex('ffdeffe7')) == 1 and
            blocks[-2][0x110:0x114] == bytes.fromhex('ffdeffe7'), 'original trap missing')
    return paths[0], code, blocks


def build():
    require(os.geteuid() and shutil.disk_usage(ROOT).free > 12 << 30 and sha(GENFW) == LOCAL_GENFW,
            'non-root, space and fixed GenFw required')
    os.umask(0o077)
    image, code, blocks = qualify()
    work = Path(tempfile.mkdtemp(prefix='debug-request-bundle-', dir=ROOT/'build'))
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
    require(files[PAYLOAD+STEM] == REQUEST_IMAGE and files[PAYLOAD+STEM+'.trustcache'] == span.CACHE,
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
