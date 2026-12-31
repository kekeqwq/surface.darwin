"""Only two fixed, read-only cold mounts of the ordinary detach experiment."""
import json
import os
import tempfile
from pathlib import Path

import apfs
import virt_detach as writer
import virt_recover as reader
from r0 import require, sha
from virt_detach_io import CASES, WORK, c2, commit, guest, reserve, store

SOURCE = WORK/'ledger-detach-ehspcjnl'
PIN = 'f6a6e3c9aec34d5c0ed320024d1f7003ca8b1067998782dff814c94138bd324f'
ROOT = reader.READER
PREFIX = 'ledger-detach-ro-'
SLOT = store.DRIVE+',readonly=on'
FILES = ('run.json', 'serial.log', 'cpu.log')


def snapshot(case):
    require(case in CASES and sha(reader.READER_REF) == reader.READER_PIN and
            SOURCE.resolve() == SOURCE and (SOURCE/'verified.json').resolve() == SOURCE/'verified.json' and
            sha(SOURCE/'verified.json') == PIN, 'not the archived detach pair and reader')
    boots = json.loads((SOURCE/'verified.json').read_bytes())['boots']
    writer.compare(boots)
    d = SOURCE/case
    require(writer.files(d, writer.capture.FILES) == boots[case]['logs'], 'wrong writer logs')
    snap = store.read_snapshot(d/'snapshot.zlib')
    token = json.loads((d/'run.json').read_bytes())['serial_tx'][1].removeprefix('put ')
    graph = writer.trace.medium(case, token, commit.fresh(), snap)
    require(all(boots[case][k] == v for k, v in graph.items()) and commit.inputs(WORK) == commit.inputs(ROOT),
            'wrong snapshot, seed or writer graph')
    return snap, token


def recipe(tmp, case):
    snap, token = snapshot(case)
    for name, pin in reader.PINS.items():
        p = ROOT/'virt-commit'/name
        require(p.resolve() == p and sha(p) == pin, 'changed read-only implementation')
    inputs = store.stage(tmp, ROOT, 'reopen', snap, recover=True)
    cmd = store.command_template(tmp, inputs)
    require(cmd.count(store.DRIVE) == 1 and cmd[cmd.index(store.DRIVE)-1] == '-drive', 'unrecognized fixture transport')
    cmd[cmd.index(store.DRIVE)] = SLOT
    cmd.extend(['-icount', 'shift=3,align=off,sleep=on'])
    efi = guest.hashes(tmp)
    ref = json.loads(reader.READER_REF.read_bytes())['results']['boots']['full']['efi']
    adt = 'EFI/UniXNU/Payloads/kernel.macho.adt'
    require(adt in efi and efi | {adt: ref[adt]} == ref and 'tcgcommit=2' in inputs[0]['args'] and
            'data-reset' not in inputs[0]['args'] and not any('blkdebug' in x for x in cmd) and
            all(token.encode() not in (tmp/'synthetic'/p).read_bytes() for p in efi) and token.encode() not in commit.inputs(ROOT)
            and token not in str(cmd) and reader.TX == ['df', 'get', 'df', 'job', 'ticks'], 'wrong cold reader inputs')
    return {'inputs': list(inputs), 'efi': efi, 'argv': cmd, 'serial_tx': reader.TX,
            'input': apfs.hash_bytes(snap), 'source': PIN}, snap, token


def bind(rec, medium):
    cmd = rec['argv'].copy()
    require(type(medium) is c2.DataMedium and cmd.count(SLOT) == 1 and cmd[cmd.index(SLOT)-1] == '-drive' and
            cmd.count('-drive') == 4 and rec['source'] == PIN and apfs.hash_bytes(medium.snapshot()) == rec['input'],
            'not a read-only copy of an audited writer snapshot')
    cmd[cmd.index(SLOT)] = SLOT.format(private=medium.checked_path())
    return cmd


def collect():
    reserve()
    os.umask(0o077)
    ledger = Path(tempfile.mkdtemp(prefix=PREFIX, dir=ROOT))
    print('reader ledger:', ledger, flush=True)
    for case in CASES:
        reserve()
        reader.private(ROOT, ledger)
        d = ledger/case
        d.mkdir(mode=0o700)
        with tempfile.TemporaryDirectory(dir=d) as stage:
            tmp = Path(stage)
            rec, snap, _ = recipe(tmp, case)
            with c2.DataMedium(snap) as medium:
                cmd = bind(rec, medium)
                try:
                    pid = guest.exchange(tmp, cmd, iter(reader.TX), readback=True)
                finally:
                    for name in ('serial.log', 'cpu.log'):
                        if (tmp/name).exists():
                            (tmp/name).rename(d/name)
                after = medium.snapshot()
                require(after == snap and guest.hashes(tmp) == rec['efi'], 'reader changed input media')
                with (d/'run.json').open('x') as fp:
                    json.dump(rec | {'qemu_pid': pid, 'output': apfs.hash_bytes(after)}, fp, indent=2)
        print(case, 'reader captured only', pid, flush=True)
    return ledger
