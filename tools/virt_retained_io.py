"""Five isolated TCG guests. Only pinned publication reconstructions and read-only snapshot clones."""
import argparse
import contextlib
import io
import json
import os
import shutil
import struct
import tempfile
from pathlib import Path

import virt_retained_build as build
from adt import decode, normalized_adt
from r0 import require, sha
from sources import ROOT
from virt_handoff_cold_io import VARS, digest, encoded
from virt_retained_build import SLOT, STORE, ctrl, hash_bytes, inputs, rng, ro, ticket

WORK = ROOT/'build/darwin-retained-njfxoi16'
PIN = '9cac7ec1443499dac74182b0e14d5f0d8a7f981b85034e90f1ed3de96a792ec6'
PREFIX = 'ledger-retained-'
COMMAND = '55575154218d987456c1ef7ba7128eb9d0dfffad8a68eeaacba6af94187da5a0'
INPUTS = 'ee625c52b306906a4dfe9fa919f141bbc164aab5138e90bde3da070cac9eb5b3'
ARMS = (*inputs.CASES, 'busy', 'mismatch')
PAGE = 'retained.bin'
KERNEL = 'EFI/UniXNU/Payloads/kernel.macho'
BUSY = 0x44574d32
TX = {**{k: ro.reader.TX for k in inputs.CASES}, 'busy': [], 'mismatch': ['df', 'job', 'ticks']}


def fixture(arm, pages):
    require(arm in ARMS and set(pages) == set(inputs.CASES), 'unknown guest or incomplete set of senders')
    origin = {'busy': 'open', 'mismatch': 'request'}.get(arm, arm)
    disk = 'cut' if arm == 'mismatch' else origin
    raw = pages[origin]
    ref = build.parent()['inputs']
    require(len(raw) == 4096 and hash_bytes(raw) == ref[origin]['reconstructed_page_sha256'] and
            (raw[8:40].hex() == ref[disk]['out_sha256']) is (arm != 'mismatch'), 'not the original publication')
    # The original consumer only changes word zero. Do not recompute its complement.
    page = struct.pack('<I', BUSY)+raw[4:] if arm == 'busy' else raw
    return disk, origin, page


def baseline():
    build.private(WORK)
    ctrl.old.reserve()
    pins = build.manifest(WORK)
    require(sha(WORK/'retained.json') == PIN and encoded(pins) == ctrl.pre.private_bytes(WORK/'retained.json'),
            'unrecognized fileset or EFI')
    paths = ['tools/virt_retained_build.py', 'tools/virt_retained_io.py', 'probe/virt_retained_fixture.inc']
    sources = build.parent()['sources'] | {k: sha(ROOT/k) for k in paths}
    return {'build': PIN, 'host': build.PARENT, 'sources': sources, 'qemu': ctrl.xnu.span.QEMU, 'vars': VARS}


def tree(raw):
    """Only a zero slot is staged. The fixture travels separately, through the emulated test BAR."""
    old = struct.pack('<32sI32x', STORE.encode(), 32)
    new = struct.pack('<32sI32x', SLOT.encode(), 32)
    require(raw.count(old) == 1 and SLOT.encode() not in raw, 'not an empty, unique placeholder')
    result = raw.replace(old, new)
    chosen = decode(result)['/chosen']
    require(STORE.encode() not in result and chosen[SLOT] == bytes(32) and chosen['random-seed'] == bytes(256)
            and 'ephemeral-storage' not in chosen, 'writer slot, wrong claim or prefilled entropy')
    return result


def hashes(tmp):
    fat = tmp/'synthetic'
    require(fat.resolve() == fat and all(not p.is_symlink() for p in fat.rglob('*')), 'linked staging input')
    return {str(p.relative_to(fat)): sha(p) for p in fat.rglob('*') if p.is_file()}


def recipe(tmp, arm, info, page, token):
    require(arm in ARMS and not list(tmp.iterdir()) and tmp.resolve() == tmp and tmp.parent == WORK, 'wrong stage')
    with contextlib.redirect_stdout(io.StringIO()):
        pcs = ro.guest.check_programs(WORK, store=True, recover=True)
        report = ctrl.c2.stage(tmp, WORK, True, commit=('reopen', bytes(32)))
        ro.guest.attach_console(tmp, report, store=True, recover=True)
        s = ctrl.c2.addresses(WORK/build.PROFILE/'mach.development.bcm2837', report['text_delta'],
                              (*ro.store.SYMBOLS, build.CLAIM))
    fat = tmp/'synthetic'
    adt = fat/rng.ADT
    require(report.pop('store_claim') == bytes(32).hex() and sha(fat/rng.LOADER) == rng.shadow.EFI_SHA,
            'unexpected store input')
    adt.write_bytes(tree(normalized_adt(adt.read_bytes())))
    report['adt_normalized_sha256'] = sha(adt)
    shutil.copyfile(WORK/'firmware/Retained.efi', fat/rng.LOADER)
    (fat/PAGE).write_bytes(page)
    efi = hashes(tmp)
    ref = inputs.references()['cases']['cut']['reader']['efi']
    require(efi == ref | {KERNEL: report['sha256'], rng.ADT: sha(adt), rng.LOADER: sha(WORK/'firmware/Retained.efi'),
                          PAGE: hash_bytes(page)} and report['branches'] == 0 and
            all(token.encode() not in (fat/p).read_bytes() for p in efi), 'EFI tree, challenge or fileset drift')
    cmd = ro.store.command_template(tmp, (report, s, pcs))
    cmd[cmd.index(ro.store.DRIVE)] = ro.SLOT
    for event in (*ticket.power.TRACE, 'pci_cfg_write'):
        cmd.extend(['-trace', 'enable='+event])
    cmd.extend(['-icount', 'shift=3,align=off,sleep=on'])
    rng.argv(cmd)
    cmd.extend(['-device', ticket.DEVICE])
    for event in (*ctrl.fault.EXTRA, 'mmio_start_success', 'mmio_stopped'):
        cmd.extend(['-trace', 'enable=pci_nvme_'+event])
    return {'arm': arm, 'inputs': [report, s, pcs], 'efi': efi, 'argv': cmd, 'serial_tx': TX[arm],
            'input': info['medium_sha256']}


def stage(arm, pages, dest=None):
    ctrl.old.reserve()
    disk, _origin, page = fixture(arm, pages)
    info, snap, token = inputs.cold.capture.source(disk)
    with tempfile.TemporaryDirectory(dir=WORK) as name, ctrl.c2.DataMedium(snap) as medium:
        tmp = Path(name)
        rec = recipe(tmp, arm, info, page, token)
        cmd = rec['argv'].copy()
        if dest is None:
            return digest(rec), digest(cmd), digest(rec['inputs']), rec['efi'][rng.ADT]
        require(dest.parent.parent == WORK and dest.parent.name.startswith(PREFIX) and dest.name == arm and
                dest.parent.resolve() == dest.parent and not dest.exists(), 'not a new private capture')
        require(digest(cmd) == COMMAND and digest(rec['inputs']) == INPUTS and cmd.count(ro.SLOT) == 1 and
                cmd[cmd.index(ro.SLOT)-1] == '-drive' and cmd.count('-drive') == 4 and cmd.count('-no-reboot') == 1
                and cmd.count(ticket.DEVICE) == 1 and sha(Path(cmd[0])) == ctrl.xnu.span.QEMU and
                sha(tmp/'vars.fd') == VARS and hashes(tmp) == rec['efi'] and type(medium) is ctrl.c2.DataMedium and
                medium.snapshot() == snap and token not in str(rec), 'not the fixed read-only transport or initial state')
        cmd[cmd.index(ro.SLOT)] = ro.SLOT.format(private=medium.checked_path())
        dest.mkdir(mode=0o700)
        try:
            if arm == 'busy':
                pid = rng.refused_guest(tmp, cmd)
            else:
                pid = ro.guest.exchange(tmp, cmd, iter(TX[arm]), readback=True)
        finally:
            for key in ('cpu.log', 'serial.log'):
                if (tmp/key).is_file():
                    (tmp/key).rename(dest/key)
        require(medium.snapshot() == snap and hashes(tmp) == rec['efi'], 'changed medium or boot tree')
        result = rec | {'output': hash_bytes(medium.snapshot()), 'qemu_pid': pid, 'parent_pid': os.getpid()}
        with (dest/'run.json').open('xb') as fp:
            fp.write(encoded(result))
        return {'recipe': digest(rec), 'pid': pid, 'logs': ro.writer.files(dest, ro.FILES)}


def collect(launch):
    os.umask(0o077)
    initial = baseline()
    rows, samples = inputs.archives()
    require(rows == build.parent()['inputs'], 'sender replay differs')
    pages = {k: sample[0] for k, sample in samples.items()}
    dry = {arm: stage(arm, pages) for arm in ARMS}
    require(len({v[1:] for v in dry.values()}) == 1 and initial == baseline(), 'not one reader')
    if not launch:
        print(json.dumps(dry, indent=2))
        return
    ledger = Path(tempfile.mkdtemp(dir=WORK, prefix=PREFIX))
    print('ledger:', ledger.name, flush=True)
    captures = {}
    for arm in ARMS:
        require(initial == baseline(), 'changed sources')
        record = stage(arm, pages, ledger/arm)
        require(record['recipe'] == dry[arm][0], 'different rehearsal')
        print(arm, record['pid'], flush=True)
        captures[arm] = record
    require(initial == baseline(), 'changes during capture')
    with (ledger/'capture.json').open('xb') as fp:
        fp.write(encoded(initial | {'captures': captures}))
    print('capture:', sha(ledger/'capture.json'), 'not qualified')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--collect', action='store_true', help='start five new read-only QEMU processes')
    collect(parser.parse_args().collect)
