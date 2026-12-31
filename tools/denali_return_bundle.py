"""Build the manually armed S046 field bundle. No external media are opened here."""
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
import tomllib
from pathlib import Path

import denali_method_bundle as old
import denali_method_live as live
import denali_return as generation
import denali_return_control as control
import denali_return_pins as pins
import denali_return_tcg as sim
import denali_timer_clear_active_usb as usb
from r0 import require, sha
from sources import ROOT

PRIOR = live.field.WORK
BUILDS = ('denali-return-nozon9ot', 'denali-return-zr5ijzie')
VM = ROOT/'build/return-vm-tcg-97vzfwxu'
VM_PIN = '6aade966d3808d0c41127f1425bc03efaad08ad848241e5f4767c1a7e0966ed9'
CONTROL = ROOT/'build/return-code-control-gartrh_o'
CONTROL_PIN = '7ea9531f347f3ed85e0456babd6cee1bd51434a1ae8f0af08f5b2b28efaa7410'
LEDGER = sim.WORK/'ledger-vo5hqha9'
SIM_PIN = '25cbb03f17b83ec16794b0c7fbdc267b990721ec5ef0d432fb936a4f1bfeb8db'
RAW = 'f3c700de188299cf805377c72f32c69b2533e5f73f882631b14532bd0248f421'
EFI = '2ae258d597ee1b2c10258c5319dd10d3b9549d0853c6fe595efbd8e80fdb9d43'
LOADER = 'cf19812cc365ca70051b402092c896c667dcf14f4600dcb31f4df7e74790ed1b'
PAYLOAD = old.PAYLOAD
STEM, DRIVER = 'return-code.macho', 'ReturnCode.efi'
FILES = {usb.ACTIVE, PAYLOAD+DRIVER, PAYLOAD+STEM, PAYLOAD+STEM+'.adt', PAYLOAD+STEM+'.trustcache'}
WITNESSES = tuple(v.replace(old.DRIVER, DRIVER) for v in old.WITNESSES)
TITLE = 'Denali XNU return code - terminal test'


def previous():
    path = PRIOR/'usb-readback.json'
    require(sha(path) == live.RECEIPT, 'wrong 115-file baseline')
    r = json.loads(path.read_bytes())
    before = live.check_receipt(r, old.previous(), json.loads((PRIOR/'verified.json').read_bytes())['files'])
    require(FILES & set(before) == {usb.ACTIVE} and sha(PRIOR/'overlay'/usb.ACTIVE) == before[usb.ACTIVE] and
            before[PAYLOAD+old.STEM] == old.REASON_IMAGE and before[PAYLOAD+old.STEM+'.trustcache'] == old.span.CACHE,
            'wrong predecessor or payload collision')
    return before


def menu():
    previous()
    src = (PRIOR/'overlay'/usb.ACTIVE).read_text()
    require(src == old.menu(), 'prior menu drift')
    for key, value in ((old.DRIVER, DRIVER), (old.STEM, STEM), ('id = "method-fix"', 'id = "return-code"'),
                       ('Denali XNU method fix - terminal test', TITLE)):
        src = generation.one(src, key, value)
    cfg = tomllib.loads(src)
    require(cfg['boot'] == {'timeout': -1, 'default': 'cpu-features'} and cfg['kits'] == {'autoload': False} and
            cfg['driver'] == [{'path': 'Payloads/'+DRIVER}] and cfg['entry'][0]['args'] == 'window-auto=0' and
            cfg['entry'][0]['path'] == 'Payloads/'+STEM and cfg['entry'][0]['confirm'] and
            [e['id'] for e in cfg['entry']] == ['return-code', 'cpu-features'], 'wrong terminal menu')
    return src


def gates():
    for folder, pin in ((VM, VM_PIN), (CONTROL, CONTROL_PIN), (LEDGER, SIM_PIN)):
        require(sim.cal.private(folder) and sha(folder/'verified.json') == pin, 'wrong private control')
    require(sha(VM/'trace.log') == '15611035a6910ccce56fe00dc286de90d8233b664f9c47211e7b8e2809e237b6' and
            sha(VM/'frame.ppm') == '175f7ba453424e365ecb7ab1def95aaa90fd4df1354101e0361f46341db7561f' and
            sha(VM/'synthetic'/PAYLOAD/'kernel.macho') == pins.IMAGE and
            tuple(int(s, 16) for s in re.findall(rb'\[[0-9a-f]+/([0-9a-f]+)/', (VM/'trace.log').read_bytes())) == pins.PCS and
            old.pixels((VM/'frame.ppm').read_bytes(), split=True) == 'da8df351f16da6ebbb59a7d72c208287c61f5cd0401f1ba892451f94ae108084',
            'early VM gate mismatch')
    controls = json.loads((CONTROL/'verified.json').read_bytes())
    for stem in ('a', 'b'):
        require(sha(CONTROL/(stem+'.elf')) == controls['elf'] and
                control.verify((CONTROL/(stem+'.uart')).read_bytes()) == controls['cases'], 'wrong EL1 controls')
    results = sim.verify(LEDGER, replay=True)
    require(results['appended']['endpoint'] == 'S046' and results['omitted']['endpoint'] == 'panic', 'C2 outcome drift')


def qualify():
    require(live.verify()['tags_without_crc'] == [1, 1, 0, 1] and sha(old.GENFW) == old.LOCAL_GENFW, 'field qualification')
    gates()
    for build in BUILDS:
        work = ROOT/'build'/build
        unit = work/live.PROFILE
        image = work/(live.PROFILE+'-fileset/kernel.macho')
        require(sim.cal.private(work) and sha(image) == pins.IMAGE != sim.IMAGE and
                sha(image.with_name('kernel.macho.trustcache')) == old.span.CACHE, 'wrong field build')
        for name, (source, pin, _) in generation.SOURCES.items():
            require(sha(source) == pin and (unit/source.name).read_text() == generation.instrument(name, source.read_text()),
                    'unexpected startup or loader change')
        for name in ('denali_return.h', 'denali_return.inc', 'denali_ec0_field_display.h', 'denali_ec0_packet.h'):
            require(sha(unit/name) == sha(ROOT/'probe'/name), 'field observer drift')
        symbols = (unit/'mach.development.map').read_text(errors='replace')
        require('_denali_sim_' not in symbols and '_denali_ec0_trial' not in symbols and
                all(k in symbols for k in (sim.SAVE, sim.DRAW, sim.NOTE, '_kernel_bootstrap_thread')), 'mixed profiles')
    image = sim.TARGET.parent/(live.PROFILE+'-fileset/kernel.macho')
    data = image.read_bytes()
    old.live.shared.validate_layout(data[:0x19a000], platform=True)
    code = data[0x4b9505c:0x4b9505c+1644]
    blocks = tuple(data[off:off+n] for off, n, _ in pins.CHECKS)
    require(hashlib.sha256(code).hexdigest() == pins.FIRST and
            all(hashlib.sha256(block).hexdigest() == h for block, (_, _, h) in zip(blocks, pins.CHECKS, strict=True)) and
            data[0x4b93488:0x4b9348c] == bytes.fromhex('f5060014') and
            data[old.live.VM_TTB_OFFSET:old.live.VM_TTB_OFFSET+16] == old.live.VM_TTB_BYTES and
            data[pins.PCS[-1]-old.span.VA:pins.PCS[-1]-old.span.VA+12] == bytes.fromhex('9f3f03d55f2003d5ffffff17') and
            blocks[14].count(bytes.fromhex('ffdeffe7')) == 1 and blocks[14][0x124:0x128] == bytes.fromhex('ffdeffe7'),
            'wrong first CPU, transfer, body or debugger path')
    with (PRIOR/'overlay'/PAYLOAD/old.STEM).open('rb') as previous_image:
        previous_image.seek(0x4b9505c)
        prior = previous_image.read(1644)
        require(code == prior[:104]+bytes.fromhex('fe3700f0de730691')+prior[112:] and
                pins.CHECKS[0][0] == 0x529419c, 'unexpected bootstrap change outside arm_init address')
        for off, n in ((0x4e8489, 3), (0x257e740, 0x2599c)):
            previous_image.seek(off)
            require(data[off:off+n] == previous_image.read(n), 'observed component or format changed')
    return image, code, blocks


def check_files(work, files):
    overlay = work/'overlay'
    require(set(files) == FILES and files[PAYLOAD+STEM] == pins.IMAGE and files[PAYLOAD+STEM+'.trustcache'] == old.span.CACHE and
            files[PAYLOAD+DRIVER] == sha(work/DRIVER) == EFI and sha(work/'VmDisplay.dll') == RAW and
            sha(work/'DarwinBoot.c') == LOADER and (overlay/usb.ACTIVE).read_text() == menu(), 'field bundle drift')
    old.fixed_tree((overlay/PAYLOAD/(STEM+'.adt')).read_bytes())
    for folder in (overlay, work/'synthetic'):
        usb.verify(folder, files, folder.stat().st_dev)
    uart = (work/'menu-serial.log').read_bytes()
    old.gic.observe_menu(uart, WITNESSES)
    require(b'XNU ENTRY:' not in uart and b'XNU ENTRY ARMED:' not in uart, 'unexpected automatic entry')


def build():
    require(os.geteuid() and shutil.disk_usage(ROOT).free > 12 << 30, 'non-root and free space')
    os.umask(0o077)
    image, code, blocks = qualify()
    work = Path(tempfile.mkdtemp(prefix='return-code-bundle-', dir=ROOT/'build'))
    print(work, flush=True)
    overlay = work/'overlay'
    dest = overlay/PAYLOAD
    dest.mkdir(parents=True)
    (overlay/usb.ACTIVE).write_text(menu())
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        for d in (work, Path(tmp)):
            raw = old.driver.build(d, code, tables=True, mmu=True, rebase=blocks, vm_display=True, field_ec0=True,
                                   tree_size=old.FIXED_TREE, trust_offset=old.FIXED_TRUST)
            require(raw == RAW and sha(d/'DarwinBoot.c') == LOADER, 'wrong generated driver')
            old.gic.convert(old.GENFW, d/'VmDisplay.dll', d/DRIVER)
            require(sha(d/DRIVER) == EFI, 'nonreproducible driver')
    shutil.copyfile(work/DRIVER, dest/DRIVER)
    shutil.copyfile(image, dest/STEM)
    shutil.copyfile(image.with_name('kernel.macho.trustcache'), dest/(STEM+'.trustcache'))
    tree = old.method.tree(old.live.bounds.field_adt(old.ORIGINAL.read_bytes(), os.urandom(256)))
    old.fixed_tree(tree)
    (dest/(STEM+'.adt')).write_bytes(tree)
    files = {k: sha(overlay/k) for k in sorted(FILES)}
    old.gic.rehearse(work, overlay, WITNESSES)
    check_files(work, files)
    manifest = {'builds': BUILDS, 'files': files, 'prior': live.RECEIPT, 'control': CONTROL_PIN, 'early_vm': VM_PIN,
                'sim': SIM_PIN, 'raw': RAW, 'loader_source': LOADER, 'menu_log': sha(work/'menu-serial.log'),
                'usb_staged': False, 'field_runtime': False, 'install_ready': False, 'erase_authorized': False}
    (work/'verified.json').write_text(json.dumps(manifest, indent=2)+'\n')
    print('offline menu only:', sha(work/'verified.json'))


if __name__ == '__main__':
    require(len(sys.argv) == 1, 'fixed build only')
    build()
