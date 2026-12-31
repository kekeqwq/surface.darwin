"""Cross-compile two separate manual Surface EFI entries for a single new file, never raw disk writes."""
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

import denali_match_map_bundle as next_cpu
import denali_ssd_gpt as first
import denali_ssd_gpt_receipt as receipt
from denali_protection import one
from denali_protection_usb import store
from denali_ssd_gpt import PAYLOAD, p, usb
from r0 import require, sha
from sources import ROOT

OBSERVATION = ROOT/'evidence/denali-ssd-gpt-live.json'
PRIOR = 'e34193a21393f629f0a7d05ce74f71a8b371681a47817956b602c836fa74fe71'
RAW = '538f80469eaf84d9cc49958441012665afce46ae0a29aa77e6c45e878ccd6e82'
SWITCH = usb.MenuSwitch('ssd-file', 156)
CREATE, READ = 'SsdNew.efi', 'SsdRead.efi'
FILES = {usb.ACTIVE, PAYLOAD+CREATE, PAYLOAD+READ} | next_cpu.FILES
CPU_WORK = ROOT/'build/match-map-bundle-6j3j9v18'
CPU_MANIFEST = '82acbaf825afb071cecb80299f70c7f5696dd9f6a0ddcc9c8baf082162f43aac'
HARDWARE = '0a8bf66d44a46eea5fb4d456d699be23ff26a400014590daa25ec4f8433f4cd1'
LOOP = ROOT/'evidence/denali-root-loop-live.json'
ROOT_LIVE = 'e156b2d38bbc5ad3557fac8adceff0a9ef917adb4219134628ce6cdab759432b'
PINS = first.PINS | {
    'probe/denali_timer_gtdt.h': 'b53089ee69e7f130dabbb6f797bc8d84aa60d2dc4da03dc40fff30a3d9a0d2a0',
    'probe/denali_ssd_pci.inc': 'cd544e3053bf26604e9fd975e19a929095649cacf33635871142298fe9719a7b',
    'probe/denali_ssd_file.inc': 'fe97aab97483f961d55513bea570d860b54977bf69bd2c153a6d126a451fc8be',
    'probe/denali_ssd_extent.inc': '303200192faefa281d0099a49a738fe4b2d3ecf0f8a6a0a32e8b70f08f685aa2'}


def inputs():
    raw = receipt.WORK/'usb-readback.json'
    require(os.geteuid() and sha(receipt.OUTPUT) == PRIOR and sha(raw) == RAW and
            all(sha(ROOT/k) == pin for k, pin in PINS.items()), 'other source or media')
    before = json.loads(raw.read_bytes())['read_only_remount_sha256']
    require(len(before) == SWITCH.prior_count and before[usb.ACTIVE] == sha(receipt.WORK/'overlay'/usb.ACTIVE) and
            set(before) & (FILES | {SWITCH.backup, SWITCH.pending}) == {usb.ACTIVE}, 'unexpected predecessor')
    require(sha(OBSERVATION)==HARDWARE and sha(LOOP)==ROOT_LIVE and
            sha(CPU_WORK/'verified.json')==CPU_MANIFEST, 'different field observations or build')
    result = json.loads(OBSERVATION.read_bytes())
    require(result['ticket'] == 'SSD01 READ PASS' and result['usb_evidence_sha256'] == PRIOR and
            result['reads'] == 10 and result['read_only_flag'] == 0 and result['geometry_match'] is True and
            result['primary_backup_match'] is True and re.fullmatch('[0-9a-f]{8}', result['table_crc32']),
            'need the matching on-screen SSD01 result, not a predicted table')
    return before, result['table_crc32']


def program(create):
    src = (ROOT/'probe/denali_ssd_gpt.c').read_text()
    stage = '02' if create else '03'
    title = 'NEW ESP FILE 64 KiB' if create else 'VERIFY ONLY / NO WRITES'
    src = one(src, 'DENALI SSD 01    UEFI / READ ONLY    no XNU', f'DENALI SSD {stage}   UEFI / {title}')
    src = one(src, 'Media RO flag = 0   (writes NOT tested)', 'Media RO flag = 0')
    anchor = 'static const char *run(void) {'
    src = one(src, anchor, '#include "denali_ssd_file.inc"\n\n'+anchor)
    src = one(src, '                error = survey(io,(UINT8 *)(UINTN)pa);', '''            {
                UINT32 id = io->Media->MediaId;
                error = survey(io,(UINT8 *)(UINTN)pa);
                if (!error) error = file_trial(target,io,(UINT8 *)(UINTN)pa,id);
            }''')
    if not create:
        src = one(src, '#include "denali_ssd_file.inc"', '#include "denali_ssd_file.inc"\n#include "denali_ssd_pci.inc"')
        src = one(src, '    app = image;', '    app = image;\n    machine = st;')
        src = one(src, '                if (!error) error = file_trial(target,io,(UINT8 *)(UINTN)pa,id);',
                  '                if (!error) aperture(target);\n'
                  '                if (!error) error = file_trial(target,io,(UINT8 *)(UINTN)pa,id);')
    src = one(src, 'SSD01 STOP', 'SSD'+stage+' STOP')
    good = ('SSD02 NEW + FLUSH + REOPEN PASS   power off, then use SSD03' if create
            else 'SSD03 READ PASS   65536 bytes and EOF match')
    src = one(src, 'SSD01 READ PASS   2 x 67 sectors equal   ZERO WRITES', good)
    return src


def config(name):
    require(re.fullmatch(r'DN[0-9A-F]{6}\.BIN', name), 'unexpected root filename')
    old = first.menu()
    extra = f'''[[entry]]
id = "ssd-new"
title = "SSD02 - create new 64 KiB test file on internal ESP"
type = "efi"
path = "Payloads/{CREATE}"
confirm = "Create {name} on the internal ESP and flush 64 KiB. Continue?"

[[entry]]
id = "ssd-read"
title = "SSD03 - after power off, read file only"
type = "efi"
path = "Payloads/{READ}"
confirm = "Verify {name} without writing. Continue?"

'''
    text = old.replace('[[entry]]', extra+'[[entry]]', 1)
    cfg = tomllib.loads(text)
    entries = cfg['entry'][:2]
    del cfg['entry'][:2]
    require(cfg == tomllib.loads(old) and cfg['boot'] == {'timeout': -1, 'default': 'cpu-features'} and
            [i['path'] for i in entries] == ['Payloads/'+CREATE, 'Payloads/'+READ] and
            all(i['type'] == 'efi' and name in i['confirm'] for i in entries), 'invalid field menu')
    text = one(text, first.parent.bundle.DRIVER, next_cpu.DRIVER)
    text = one(text, first.parent.bundle.STEM, next_cpu.STEM)
    text = one(text, first.parent.bundle.TITLE, next_cpu.TITLE)
    text = one(text, 'id = "root-loop"', 'id = "cpu-map"')
    actual = tomllib.loads(text)
    require(actual['driver']==[{'path':'Payloads/'+next_cpu.DRIVER}] and
            actual['kits']=={'autoload':False} and actual['boot']==cfg['boot'] and
            [i['id'] for i in actual['entry']]==['ssd-new','ssd-read','ssd-gpt','cpu-map','cpu-features'] and
            actual['entry'][3]['path']=='Payloads/'+next_cpu.STEM, 'wrong manual CPU mapping entry')
    return text


def header(name, seed, crc):
    return (f'#define TRIAL_NAME L"{name}"\n#define TRIAL_SHORT "{name.replace(".", "")}"\n'
            f'#define TRIAL_SEED 0x{seed}U\n#define TRIAL_TABLE 0x{crc}U\n')


def compile_pair(work, out):
    inc = p.check('edk2')/'MdePkg/Include'
    common = [p.CC, *p.probe.CROSS, '-isystem', inc, '-isystem', inc/'AArch64', '-fshort-wchar',
              '-I', work, '-I', ROOT/'probe']
    subprocess.run([*common, ROOT/'probe/pci_identity.c', '-o', 'identity.obj'], cwd=work, check=True, timeout=30)
    for create, name in ((True,CREATE), (False,READ)):
        src = work/(name+'.c')
        src.write_text(program(create))
        subprocess.run([*common, '-DTRIAL_CREATE='+str(int(create)), src, '-o', name+'.obj'],
                       cwd=work, check=True, timeout=30)
        subprocess.run([p.efi.LLD/'lld-link', *p.probe.LINK[:-3], '/base:0x140000000', '/out:'+str(out/name),
                        'identity.obj', name+'.obj'], cwd=work, check=True, timeout=30)


def manifest(work, name, seed):
    _, crc = inputs()
    require(re.fullmatch('[0-9a-f]{8}', seed) and (work/'ssd_trial.h').read_text() == header(name,seed,crc),
            'other trial bytes')
    folder = work/'overlay'
    require((folder/usb.ACTIVE).read_text() == config(name), 'altered menu')
    cpu = json.loads((CPU_WORK/'verified.json').read_bytes())['files']
    require(set(cpu)==next_cpu.FILES and all(sha(folder/k)==v for k,v in cpu.items()), 'mixed CPU payloads')
    for create, fname in ((True,CREATE), (False,READ)):
        data = (folder/PAYLOAD/fname).read_bytes()
        p.probe.inspect(data)
        require((work/(fname+'.c')).read_text() == program(create) and name.encode('utf-16-le') in data and
                (b'SSD02 NEW + FLUSH' in data) == create and (b'SSD03 READ PASS' in data) != create and
                (b'NAME EXISTS' in data) == create and (b'FAT chain' in data) != create, 'wrong role')
    return {'filename': name, 'bytes': 65536, 'seed': seed, 'table_crc32': crc,
            'inputs': PINS | {'tools/denali_ssd_file.py': sha(Path(__file__))},
            'source_photo_record': sha(OBSERVATION), 'prior_receipt': RAW, 'prior_usb': PRIOR,
            'files': {k: sha(folder/k) for k in sorted(FILES)},
            'cpu_manifest': CPU_MANIFEST, 'prior_root_live': ROOT_LIVE,
            'manual_entries': [i['title'] for i in tomllib.loads(config(name))['entry']],
            'ssd_uefi_only': True, 'existing_file_writes': False, 'firmware_variable_writes': False,
            'raw_writes': False, 'disk_erase': False, 'hardware_result': False}


def build():
    _, crc = inputs()
    name, seed = 'DN'+secrets.token_hex(3).upper()+'.BIN', secrets.token_hex(4)
    work = Path(tempfile.mkdtemp(prefix='ssd-file-', dir=ROOT/'build'))
    print(work.name, flush=True)
    folder = work/'overlay'
    (folder/PAYLOAD).mkdir(parents=True)
    (folder/usb.ACTIVE).write_text(config(name))
    (work/'ssd_trial.h').write_text(header(name,seed,crc))
    compile_pair(work,folder/PAYLOAD)
    for k in sorted(next_cpu.FILES):
        subprocess.run(['/bin/cp','-c',CPU_WORK/'overlay'/k,folder/k],check=True)
    store(work/'verified.json',manifest(work,name,seed))
    print(name, sha(work/'verified.json'))


if __name__ == '__main__':
    os.umask(0o077)
    require(len(sys.argv) == 1, 'fixed field build')
    build()
