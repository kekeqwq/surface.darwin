"""Manual SSD04 after SSD02/03. Remove the file creator from the menu and preserve all previous payloads."""
import argparse
import json
import os
import shutil
import tempfile
import tomllib
from pathlib import Path

import denali_ssd_file_usb as previous
import denali_ssd_file_live as live
import denali_ssd_xnu_bundle as bundle
from denali_protection_usb import current,idle,store
from denali_ssd_xnu_bundle import usb
from r0 import require,sha
from sources import ROOT

WORK=ROOT/'build/ssd-xnu-bundle-3xa5ow62'
MANIFEST='64026ffa4df0ec0d6010ef90c2ba5e5912543998c5ec677677155e6fc8cb8f19'
SWITCH=usb.MenuSwitch('ssd-regs',163)
FILES=bundle.FILES|{usb.ACTIVE}


def predecessor():
    doc=live.receipt.OUTPUT
    attachment,=previous.WORK.glob('attachment-*.json')
    require(sha(doc)==live.USB and sha(attachment)==json.loads(doc.read_bytes())['attachment']['attachment_sha256'],
            'different SSD02/03 attachment')
    return json.loads(attachment.read_bytes())|{'identity':previous.predecessor()['identity']}


def menu():
    name=json.loads((previous.WORK/'verified.json').read_bytes())['filename']
    old=(previous.WORK/'overlay'/usb.ACTIVE).read_text()
    require(old==previous.bundle.config(name),'other predecessor menu')
    head,_,reader,gpt,entry,features=old.split('[[entry]]')
    one=bundle.build.one
    cpu=previous.bundle.next_cpu
    head=one(head,cpu.DRIVER,bundle.DRIVER)
    entry=one(entry,'id = "cpu-map"','id = "ssd-regs"')
    entry=one(entry,cpu.STEM,bundle.STEM)
    entry=one(entry,cpu.TITLE,bundle.TITLE)
    text='[[entry]]'.join((head,entry,reader,gpt,features))
    doc=tomllib.loads(text)
    require([i['id'] for i in doc['entry']]==['ssd-regs','ssd-read','ssd-gpt','cpu-features'] and
            doc['boot']=={'timeout':-1,'default':'cpu-features'} and doc['kits']=={'autoload':False} and
            doc['driver']==[{'path':'Payloads/'+bundle.DRIVER}] and 'SsdNew.efi' not in text and
            doc['entry'][0]['confirm']==tomllib.loads(old)['entry'][3]['confirm'], 'unintended boot path')
    return text


def inputs():
    require(os.geteuid() and WORK.resolve(strict=True)==WORK and WORK.stat().st_uid==os.geteuid() and
            sha(WORK/'verified.json')==MANIFEST and sha(live.OUTPUT)==bundle.build.PINS[live.OUTPUT] and
            sha(live.CPU)==bundle.build.PINS[live.CPU] and sha(previous.WORK/'verified.json')==previous.MANIFEST,
            'different inputs or hardware')
    predecessor()
    old=previous.WORK/'usb-readback.json'
    require(sha(old)==live.RAW,'bad previous readback')
    before=json.loads(old.read_bytes())['read_only_remount_sha256']
    item=json.loads((WORK/'verified.json').read_bytes())
    cfg=WORK/'overlay'/usb.ACTIVE
    require(cfg.read_text()==menu() and item['compared']==89 and set(item['files'])==bundle.FILES and
            item['inputs']['bundle']==sha(Path(bundle.__file__)) and
            item['inputs']['builder']==sha(Path(bundle.build.__file__)) and
            all(sha(WORK/'overlay'/k)==v for k,v in item['files'].items()) and
            set(before)&(FILES|{SWITCH.backup,SWITCH.pending})=={usb.ACTIVE},'bundle mismatch')
    return before,item['files']|{usb.ACTIVE:sha(cfg)}


def reserve(whole, part, prior):
    start = current(whole, part, prior)
    require(not list(WORK.glob('attachment-*.json')), 'already reserved; do not retry this transaction')
    path = WORK/f'attachment-{start["session"]}.json'
    store(path, start)
    pin = sha(path)

    def guard():
        require(sha(path) == pin and current(whole, part, prior) == start, 'USB attachment changed')

    guard()
    return guard


def deploy():
    print('Verifying the SSD04 observer, prior attachment and manual XNU entry', flush=True)
    old, new = inputs()
    receipt = WORK/'usb-readback.json'
    require(len(old) == SWITCH.prior_count and set(new) == FILES and set(old) & set(new) == {usb.ACTIVE} and
            not os.path.lexists(receipt) and not list(WORK.glob('attachment-*.json')) and
            not list(WORK.glob('ssd-regs-usb-prior-*')), 'already used or wrong file set')
    print('Local checks complete. Identifying fresh attachment', flush=True)
    prior = predecessor()
    whole, part = usb.find_target()
    current(whole, part, prior)
    usb.mounted(whole, part, True)
    overlay = WORK/'overlay'
    require(shutil.disk_usage(usb.MOUNT).free > (128 << 20)+sum((overlay/k).stat().st_size for k in new) and
            shutil.disk_usage(ROOT).free > 128 << 20, 'USB or host space')
    idle()
    guard = reserve(whole, part, prior)
    local = Path(tempfile.mkdtemp(prefix='ssd-regs-usb-prior-', dir=WORK))/Path(SWITCH.backup).name

    def remount(writable):
        guard()
        print(usb.disk('unmount', part).decode().strip(), flush=True)
        guard()
        args = ('mount', part) if writable else ('mount', 'readOnly', part)
        print(usb.disk(*args).decode().strip(), flush=True)
        guard()
        return usb.mounted(whole, part, writable)

    dev = remount(False)
    print('Checking the 163 prior files read-only', flush=True)
    usb.preflight(usb.MOUNT, dev, old, new, SWITCH)
    guard()
    original = (usb.MOUNT/usb.ACTIVE).read_bytes()
    with local.open('xb') as f:
        f.write(original)
        f.flush()
        os.fsync(f.fileno())
    require(sha(local) == old[usb.ACTIVE], 'wrong backup')
    print('read-only preflight: 163 files; local backup verified', flush=True)
    dev = remount(True)
    guard()
    print('Stage with second preflight and menu last', flush=True)
    result = usb.stage(usb.MOUNT, dev, overlay, old, new, original, SWITCH)
    guard()
    dev = remount(False)
    print('Checking 168 files on the read-only remount', flush=True)
    usb.verify(usb.MOUNT, result, dev)
    require(result == old | new | {SWITCH.backup: old[usb.ACTIVE]} and len(result) == 168 and
            sum(result[k] == v for k, v in old.items()) == 162 and not os.path.lexists(usb.MOUNT/SWITCH.pending) and
            (usb.MOUNT/SWITCH.backup).read_bytes() == local.read_bytes() == original, 'readback or rollback mismatch')
    guard()
    print(usb.disk('eject', whole).decode().strip(), flush=True)
    require(not os.path.ismount(usb.MOUNT), 'still mounted')
    store(receipt, {'before_sha256': old, 'read_only_remount_sha256': result, 'volume_uuid': usb.UUID,
                    'whole_bytes': usb.SIZE, 'disk_at_deployment': whole, 'partition_at_deployment': part,
                    'local_rollback': str(local.relative_to(ROOT)), 'ejected': True, 'hardware_execution': False,
                    'internal_media_modified': False})
    print(receipt, len(result), 'files verified', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--deploy', action='store_true')
    options = parser.parse_args()
    os.umask(0o077)
    cfg=WORK/'overlay'/usb.ACTIVE
    if not os.path.lexists(cfg):
        with cfg.open('x') as f:
            f.write(menu())
    if options.deploy:
        deploy()
    else:
        inputs()
        print('Verified field SSD04 observer and menu locally. No device opened.')
