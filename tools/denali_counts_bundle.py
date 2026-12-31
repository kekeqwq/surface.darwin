"""Build and rehearse the S049 single-CPU field diagnostic on private files only."""
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
import tomllib
from pathlib import Path

import denali_counts as counts
import denali_counts_control as control
import denali_counts_gop as gop
import denali_counts_layout as layout
import denali_counts_pins as pins
import denali_counts_tcg as tcg
import denali_return_bundle as prior
import denali_timer_clear_active_usb as usb
from r0 import require, sha
from sources import ROOT

PRIOR = counts.live.field.WORK
VM = ROOT/'build/counts-vm-tcg-lnz5okw7'
VM_PIN = 'e1d7ff9d867cda1c2423e059cadee985b0b6aa72be214e04bcd8ef7e39caa446'
CONTROL = ROOT/'build/counts-control-90rxis76'
CONTROL_PIN = '873636eb191b36f84cf14f7ada084dab1f645e5620c1019d0fb677a347c8a1e7'
LEDGER = tcg.WORK/'ledger-xmoa9plt'
SIM_PIN = 'bdd2453b9cee14d6ba5609dfabed17b3d807b1d776be518b5ed6699fbb5faa1f'
GOP = gop.WORK/'ledger-k5cpmp2h'
GOP_PIN = '4eedd71d42857960db510896f6feeebc052508212aa05babf8d060f36e6fffa0'
RAW = '126842043e9ab242bb531057e9b194aff90bbdb23102aa139dd3c79a52a77891'
EFI = 'bb0cfa2f8851d1c1cc8897d20b00ebf6ce4d29f67b41179907be77010400fe6b'
LOADER = '3f54c7da25f4f3d3b578029d1ed127db734beedf2d8e5e78cb5372ae0f071a4e'
PAYLOAD = prior.PAYLOAD
STEM, DRIVER = 'cache-counts.macho', 'CacheCounts.efi'
TITLE = 'Denali XNU cache counts - terminal test'
FILES = {usb.ACTIVE, PAYLOAD+DRIVER, PAYLOAD+STEM, PAYLOAD+STEM+'.adt', PAYLOAD+STEM+'.trustcache'}
WITNESSES = tuple(v.replace(prior.DRIVER, DRIVER) for v in prior.WITNESSES)
SHARED = ('denali_entry_live.py', 'denali_vm_live.py', 'denali_vm_tcg.py', 'denali_timer_clear_active_usb.py')


def previous():
    receipt = PRIOR/'usb-readback.json'
    require(sha(receipt) == counts.live.RECEIPT, 'wrong predecessor')
    r = json.loads(receipt.read_bytes())
    baseline = r['read_only_remount_sha256']
    require(len(baseline) == usb.CACHE_COUNTS.prior_count and r['ejected'] is True and r['volume_uuid'] == usb.UUID and
            r['whole_bytes'] == usb.SIZE and baseline[usb.ACTIVE] == sha(PRIOR/'overlay'/usb.ACTIVE) and
            baseline[PAYLOAD+prior.STEM] == prior.pins.IMAGE and baseline[PAYLOAD+prior.STEM+'.trustcache'] == gop.span.CACHE
            and set(baseline) & (FILES | {usb.CACHE_COUNTS.pending, usb.CACHE_COUNTS.backup}) == {usb.ACTIVE},
            'other USB lineage or occupied names')
    return baseline


def menu():
    previous()
    src = (PRIOR/'overlay'/usb.ACTIVE).read_text()
    require(src == prior.menu(), 'unexpected S046 menu')
    for a, b in ((prior.DRIVER, DRIVER), (prior.STEM, STEM), ('id = "return-code"', 'id = "cache-counts"'),
                 (prior.TITLE, TITLE)):
        src = counts.one(src, a, b)
    cfg = tomllib.loads(src)
    require(cfg['boot'] == {'timeout': -1, 'default': 'cpu-features'} and cfg['kits'] == {'autoload': False} and
            cfg['driver'] == [{'path': 'Payloads/'+DRIVER}] and cfg['entry'][0]['path'] == 'Payloads/'+STEM and
            cfg['entry'][0]['args'] == 'window-auto=0' and cfg['entry'][0]['confirm'] and
            [e['id'] for e in cfg['entry']] == ['cache-counts', 'cpu-features'], 'wrong diagnostic menu')
    return src


def gates():
    for root, pin in ((VM, VM_PIN), (CONTROL, CONTROL_PIN), (LEDGER, SIM_PIN), (GOP, GOP_PIN)):
        require(tcg.cal.private(root) and sha(root/'verified.json') == pin, 'unexpected private ledger')
    vm = json.loads((VM/'verified.json').read_bytes())
    require(vm['fileset_sha256'] == sha(VM/'synthetic'/PAYLOAD/'kernel.macho') == pins.IMAGE and
            sha(VM/'trace.log') == '0d499f464027af4c4dabd7b488f91e0e61d0c146263f667aab95207a9b69e164' and
            sha(VM/'frame.ppm') == '175f7ba453424e365ecb7ab1def95aaa90fd4df1354101e0361f46341db7561f' and
            tuple(int(s, 16) for s in re.findall(rb'\[[0-9a-f]+/([0-9a-f]+)/', (VM/'trace.log').read_bytes())) == pins.PCS and
            prior.old.pixels((VM/'frame.ppm').read_bytes(), split=True) == vm['tile_rgb_sha256'] and
            b'window head=0xA878000' in (VM/'serial.log').read_bytes(), 'early VM mismatch')
    record = json.loads((CONTROL/'verified.json').read_bytes())
    for k in ('a', 'b'):
        require(sha(CONTROL/(k+'.elf')) == record['elf'] and sha(CONTROL/(k+'.uart')) == record['uart'] and
                control.verify((CONTROL/(k+'.uart')).read_bytes()) == record['cases'], 'bad EL1 control')
    guests = tcg.verify(LEDGER, replay=True)
    observation = gop.verify(GOP, replay=True)
    require(guests['omitted']['endpoint'] == 'panic' and guests['appended']['endpoint'] == 'S049' and
            observation['verified_pixels'] == 11264 and len({observation['qemu_pid'], *(v['pid'] for v in guests.values())}) == 3
            and len({observation['image'], tcg.IMAGE, pins.IMAGE}) == 3, 'unexpected outcome or mixed guests')


def qualify():
    doc = ROOT/'evidence/denali-return-code-live.json'
    require(sha(doc) == counts.LIVE and counts.live.verify() == json.loads(doc.read_bytes())['record'] and
            sha(prior.old.GENFW) == prior.old.LOCAL_GENFW, 'wrong S046 live evidence or GenFw')
    historical = ROOT/'evidence/denali-return-code-candidate.json'
    require(sha(historical) == json.loads(doc.read_bytes())['candidate_sha256'], 'wrong previous version')
    for path, pin in json.loads(historical.read_bytes())['inputs'].items():
        p = ROOT/path
        require(sha(PRIOR/'source-at-test'/p.name if p.name in SHARED else p) == pin, 'prior source drift: '+path)
    gates()
    boundary = layout.qualify()
    image = tcg.FIELD/(counts.PROFILE+'-fileset/kernel.macho')
    data = image.read_bytes()
    prior.old.live.shared.validate_layout(data[:0x19a000], platform=True)
    code = data[0x4b9505c:0x4b9505c+1644]
    blocks = tuple(data[off:off+n] for off, n, _ in pins.CHECKS)
    done = pins.PCS[-1]-gop.span.VA
    require(sha(image) == pins.IMAGE == tcg.FIELD_IMAGE and hashlib.sha256(code).hexdigest() == pins.FIRST and
            all(hashlib.sha256(block).hexdigest() == h for block, (_, _, h) in zip(blocks, pins.CHECKS, strict=True)) and
            data[0x4b93488:0x4b9348c] == bytes.fromhex('f5060014') and blocks[3][:16] == prior.old.live.VM_TTB_BYTES and
            pins.CHECKS[3][0] == prior.old.live.VM_TTB_OFFSET and data[done:done+12] == bytes.fromhex('9f3f03d55f2003d5ffffff17')
            and blocks[14].count(bytes.fromhex('ffdeffe7')) == 1 and blocks[14][0x124:0x128] == bytes.fromhex('ffdeffe7'),
            'wrong CPU0, transfer or debugger path')
    with (PRIOR/'overlay'/PAYLOAD/prior.STEM).open('rb') as prev:
        prev.seek(0x4b9505c)
        head = prev.read(1644)
        require(code == head[:108]+bytes.fromhex('dea30b91')+head[112:] and pins.CHECKS[0][0] == 0x52942e8,
                'unexpected bootstrap change outside arm_init address')
        for off, n in ((0x4e8489, 3), (0x257e740, 0x2599c)):
            prev.seek(off)
            require(data[off:off+n] == prev.read(n), 'observed component or format changed')
    return image, code, blocks, boundary


def manifest(work, files, boundary):
    return {'builds': [w.name for w in layout.FIELD_PAIR], 'files': files, 'prior': counts.live.RECEIPT,
            'early_vm': VM_PIN, 'control': CONTROL_PIN, 'sim': SIM_PIN, 'gop': GOP_PIN, 'layout': boundary,
            'raw': RAW, 'loader_source': LOADER, 'menu_log': sha(work/'menu-serial.log'),
            'usb_staged': False, 'field_runtime': False, 'install_ready': False, 'erase_authorized': False}


def check_files(work, files):
    overlay = work/'overlay'
    require(set(files) == FILES and files[PAYLOAD+STEM] == pins.IMAGE and files[PAYLOAD+STEM+'.trustcache'] == gop.span.CACHE
            and files[PAYLOAD+DRIVER] == sha(work/DRIVER) == EFI and sha(work/'VmDisplay.dll') == RAW and
            sha(work/'DarwinBoot.c') == LOADER and (overlay/usb.ACTIVE).read_text() == menu(), 'field bundle drift')
    prior.old.fixed_tree((overlay/PAYLOAD/(STEM+'.adt')).read_bytes())
    require({str(f.relative_to(overlay)) for f in overlay.rglob('*') if f.is_file()} == FILES, 'extra overlay input')
    for folder in (overlay, work/'synthetic'):
        usb.verify(folder, files, folder.stat().st_dev)
    uart = (work/'menu-serial.log').read_bytes()
    prior.old.gic.observe_menu(uart, WITNESSES)
    require(b'XNU ENTRY:' not in uart and b'XNU ENTRY ARMED:' not in uart, 'unexpected automatic entry')


def build():
    require(os.geteuid() and shutil.disk_usage(ROOT).free > 12 << 30, 'non-root and free space')
    os.umask(0o077)
    image, code, blocks, boundary = qualify()
    work = Path(tempfile.mkdtemp(prefix='cache-counts-bundle-', dir=ROOT/'build'))
    print(work, flush=True)
    overlay = work/'overlay'
    dest = overlay/PAYLOAD
    dest.mkdir(parents=True)
    (overlay/usb.ACTIVE).write_text(menu())
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        for d in (work, Path(tmp)):
            raw = prior.old.driver.build(d, code, tables=True, mmu=True, rebase=blocks, vm_display=True, field_ec0=True,
                                         tree_size=prior.old.FIXED_TREE, trust_offset=prior.old.FIXED_TRUST)
            require(raw == RAW and sha(d/'DarwinBoot.c') == LOADER, 'wrong generated driver')
            prior.old.gic.convert(prior.old.GENFW, d/'VmDisplay.dll', d/DRIVER)
            require(sha(d/DRIVER) == EFI, 'nonreproducible driver')
    shutil.copyfile(work/DRIVER, dest/DRIVER)
    shutil.copyfile(image, dest/STEM)
    shutil.copyfile(image.with_name('kernel.macho.trustcache'), dest/(STEM+'.trustcache'))
    tree = prior.old.method.tree(prior.old.live.bounds.field_adt(prior.old.ORIGINAL.read_bytes(), os.urandom(256)))
    prior.old.fixed_tree(tree)
    (dest/(STEM+'.adt')).write_bytes(tree)
    files = {k: sha(overlay/k) for k in sorted(FILES)}
    prior.old.gic.rehearse(work, overlay, WITNESSES)
    check_files(work, files)
    (work/'verified.json').write_text(json.dumps(manifest(work, files, boundary), indent=2)+'\n')
    print('offline menu only:', sha(work/'verified.json'))


if __name__ == '__main__':
    require(len(sys.argv) == 1, 'fixed build only')
    build()
