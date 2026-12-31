"""Build a manual ARM64 EFI SSD reader and retain the field-only XNU work-loop entry. No emulator."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

import denali_gic_id_live as live
import denali_root_loop_evidence as parent
import pci_entry as p
from denali_protection_usb import store
from denali_root_loop_bundle import PAYLOAD, usb
from r0 import require, sha
from sources import ROOT

LIVE = '640303b11bcdb53f255f9bdf546f5c2b64e874dd1633991802b1c963e69fc885'
XNU = '4a20acc4697637552776ab46df48b04f3a92bf651549211f7c1cedc636870e67'
TITLE = 'Denali SSD GPT - read only'
DRIVER = 'SsdGpt.efi'
SWITCH = usb.MenuSwitch('ssd-gpt', 150)
FILES = parent.bundle.FILES | {PAYLOAD+DRIVER}
PINS = {'probe/denali_ssd_gpt.c': '9aef8d29e0cee069581a3e20735c81668f4b79e0885e298fad1d0bf19b8162fe',
        'probe/pci_identity.c': '491540f993495a573605f3eea7290c58f64c065a60cd68b5c5b6912192552d95',
        'probe/pci_identity.h': '12bdee03adb41dfb0d752ad7b6745b14fec62f4ef4714bb142ec764132e40a12'}


def baseline():
    raw = live.receipt.WORK/'usb-readback.json'
    require(sha(live.OUTPUT) == LIVE and sha(live.receipt.OUTPUT) == live.USB and sha(raw) == live.RAW and
            sha(parent.CANDIDATE) == XNU and sha(parent.WORK/'verified.json') == parent.MANIFEST and
            all(sha(ROOT/k) == pin for k, pin in PINS.items()), 'other sources, photo, or verified media')
    prior = json.loads(raw.read_bytes())['read_only_remount_sha256']
    require(len(prior) == 150 and prior[usb.ACTIVE] == sha(live.receipt.WORK/'overlay'/usb.ACTIVE)
            and prior['EFI/BOOT/BOOTAA64.EFI'] == parent.bundle.old.gic.FALLBACK_SHA and
            prior[PAYLOAD+'CpuFeatures.efi'] == parent.bundle.old.gic.CPU_SHA and
            set(prior) & (FILES | {SWITCH.backup, SWITCH.pending}) == {usb.ACTIVE}, 'different prior disk')
    return prior


def menu():
    old = (parent.WORK/'overlay'/usb.ACTIVE).read_text()
    require(old == parent.bundle.menu(), 'other manual XNU menu')
    item = f'''[[entry]]
id = "ssd-gpt"
title = "{TITLE}"
type = "efi"
path = "Payloads/{DRIVER}"
confirm = "Read only the internal SSD partition tables with UEFI. Continue?"

'''
    src = old.replace('[[entry]]', item+'[[entry]]', 1)
    cfg = tomllib.loads(src)
    first = cfg['entry'].pop(0)
    require(cfg == tomllib.loads(old) and first['type'] == 'efi' and first['path'] == 'Payloads/'+DRIVER and
            cfg['boot'] == {'timeout': -1, 'default': 'cpu-features'} and cfg['kits'] == {'autoload': False},
            'unattended entry or unexpected changes')
    return src


def image(work):
    inc = p.check('edk2')/'MdePkg/Include'
    sources = ('denali_ssd_gpt', 'pci_identity')
    for name in sources:
        subprocess.run([p.CC, *p.probe.CROSS, '-isystem', inc, '-isystem', inc/'AArch64', '-fshort-wchar',
                        ROOT/'probe'/(name+'.c'), '-o', name+'.obj'], cwd=work, check=True, timeout=30)
    subprocess.run([p.efi.LLD/'lld-link', *p.probe.LINK[:-3], '/base:0x140000000', '/map:ssd.map', '/out:'+DRIVER,
                    *(n+'.obj' for n in sources)], cwd=work, check=True, timeout=30)
    data = (work/DRIVER).read_bytes()
    require(b'SSD01 READ PASS' in data and b'SSD01 STOP' in data and b'DENALI SSD 01' in data,
            'missing terminal labels')
    return p.probe.inspect(data)


def manifest(work):
    baseline()
    overlay = work/'overlay'
    files = {k: sha(overlay/k) for k in sorted(FILES)}
    pinned = json.loads(parent.CANDIDATE.read_bytes())['manifest']['files']
    require(files[PAYLOAD+DRIVER] == sha(work/DRIVER) and (overlay/usb.ACTIVE).read_text() == menu()
            and all(files[k] == v for k, v in pinned.items() if k != usb.ACTIVE)
            and files[PAYLOAD+parent.bundle.STEM] == parent.tcg.IMAGE, 'incorrect EFI, menu or field payload')
    return {'scope': 'Manual UEFI GPT reader plus separate XNU terminal entry. No SSD write or XNU storage claim.',
            'inputs': PINS | {'tools/denali_ssd_gpt.py': sha(Path(__file__))}, 'gic_id_photo': LIVE,
            'previous_usb': live.USB, 'previous_readback': live.RAW, 'xnu_candidate': XNU,
            'efi': p.probe.inspect((work/DRIVER).read_bytes()), 'files': files,
            'manual_entries': [entry['title'] for entry in tomllib.loads(menu())['entry']],
            'firmware_reads_lba_count': [[0, 1], [1, 1], [2, 32], [2000409263, 1], [2000409231, 32]],
            'reverse_repeat': True, 'boot_default': 'cpu-features', 'timeout': -1,
            'disk_write_path': False, 'automatic_transfer': False, 'hardware_result': False}


def build():
    require(os.geteuid() and len(sys.argv) == 1, 'fixed non-root build')
    baseline()
    work = Path(tempfile.mkdtemp(prefix='ssd-gpt-', dir=ROOT/'build'))
    print(work.name, flush=True)
    image(work)
    out = work/'overlay'
    (out/PAYLOAD).mkdir(parents=True)
    for k in sorted(parent.bundle.FILES-{usb.ACTIVE}):
        subprocess.run(['/bin/cp', '-c', parent.WORK/'overlay'/k, out/k], check=True, timeout=30)
    shutil.copyfile(work/DRIVER, out/PAYLOAD/DRIVER)
    (out/usb.ACTIVE).write_text(menu())
    store(work/'verified.json', manifest(work))
    print(sha(work/'verified.json'), sha(work/DRIVER))


if __name__ == '__main__':
    os.umask(0o077)
    build()
