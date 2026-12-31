"""Fresh, read-only Darwin mounts of the two pinned feedback-writer outputs only."""
import json
import os
import tempfile
from pathlib import Path

import apfs
import virt_detach_mount as mount
import virt_detach_ro as reader
import virt_feedback_verify as writer
from r0 import require, sha
from virt_detach_io import CASES, c2, commit, guest, reserve, store
from virt_feedback_io import FILES, WORK

SOURCE = WORK/'ledger-feedback-wulbw4up'
PIN = 'e54c2c722caf85fbec9c16c24aae5509590e442970d3c10a54a8a8ebbb42fda6'
PREFIX = 'ledger-feedback-ro-'
ROOT = reader.ROOT
SLOT = store.DRIVE+',readonly=on'


def writers():
    writer.io.private(SOURCE)
    p = SOURCE/'verified.json'
    require(p.resolve() == p and p.stat().st_nlink == 1 and sha(p) == PIN, 'wrong feedback pair')
    result = json.loads(p.read_bytes())
    require(result['manifest'] == writer.io.PIN and result['reference'] == writer.io.REF_PIN,
            'not the pinned feedback build')
    writer.compare(result['boots'])
    return result['boots']


def snapshot(case):
    require(case in CASES, 'only the fixed feedback outputs')
    d = SOURCE/case
    row = writers()[case]
    require(writer.previous.files(d, FILES) == row['logs'], 'writer input or output changed')
    snap = store.read_snapshot(d/'snapshot.zlib')
    token = json.loads((d/'run.json').read_bytes())['serial_tx'][1].removeprefix('put ')
    observed = writer.check.trace.medium(case, token, commit.fresh(), snap)
    require(all(row[k] == v for k, v in observed.items()) and
            commit.inputs(WORK) == commit.inputs(ROOT) == commit.inputs(reader.WORK), 'different snapshot or seed')
    return snap, token


def recipe(tmp, case):
    snap, token = snapshot(case)
    base = reader.reader
    require(sha(base.READER_REF) == base.READER_PIN, 'wrong original reader')
    for name, digest in base.PINS.items():
        p = ROOT/'virt-commit'/name
        require(p.resolve() == p and sha(p) == digest, 'changed read-only implementation')
    ins = store.stage(tmp, ROOT, 'reopen', snap, recover=True)
    cmd = store.command_template(tmp, ins)
    require(cmd.count(store.DRIVE) == cmd.count('-no-reboot') == 1 and cmd[cmd.index(store.DRIVE)-1] == '-drive',
            'unexpected reader drive')
    cmd[cmd.index(store.DRIVE)] = SLOT
    cmd.extend(['-icount', 'shift=3,align=off,sleep=on'])
    efi = guest.hashes(tmp)
    ref = json.loads(base.READER_REF.read_bytes())['results']['boots']['full']['efi']
    adt = 'EFI/UniXNU/Payloads/kernel.macho.adt'
    require(adt in efi and efi | {adt: ref[adt]} == ref and ins[0]['store_claim'] == writer.io.ticket.window(snap).hex()
            and 'tcgcommit=2' in ins[0]['args'] and 'data-reset' not in ins[0]['args'] and token not in str(cmd) and
            not any('blkdebug' in x or 'pci-testdev' in x for x in cmd) and
            all(token.encode() not in (tmp/'synthetic'/p).read_bytes() for p in efi) and
            token.encode() not in commit.inputs(ROOT) and base.TX == ['df', 'get', 'df', 'job', 'ticks'],
            'unexpected boot file, serial data, injection or claim')
    return {'inputs': list(ins), 'argv': cmd, 'efi': efi, 'serial_tx': base.TX, 'input': apfs.hash_bytes(snap),
            'source': PIN}, snap, token


def bind(rec, medium):
    cmd = rec['argv'].copy()
    require(type(medium) is c2.DataMedium and cmd.count(SLOT) == 1 and cmd.count('-drive') == 4 and
            cmd[cmd.index(SLOT)-1] == '-drive' and rec['source'] == PIN and
            apfs.hash_bytes(medium.snapshot()) == rec['input'], 'not a read-only feedback clone')
    cmd[cmd.index(SLOT)] = SLOT.format(private=medium.checked_path())
    return cmd


def collect():
    reserve()
    os.umask(0o077)
    ledger = Path(tempfile.mkdtemp(prefix=PREFIX, dir=ROOT))
    reader.reader.private(ROOT, ledger)
    print('reader ledger:', ledger, flush=True)
    for case in CASES:
        reserve()
        d = ledger/case
        d.mkdir(mode=0o700)
        with tempfile.TemporaryDirectory(dir=d) as stage:
            tmp = Path(stage)
            rec, snap, _ = recipe(tmp, case)
            with c2.DataMedium(snap) as medium:
                cmd = bind(rec, medium)
                try:
                    pid = guest.exchange(tmp, cmd, iter(rec['serial_tx']), readback=True)
                finally:
                    for name in ('serial.log', 'cpu.log'):
                        if (tmp/name).exists():
                            (tmp/name).rename(d/name)
                after = medium.snapshot()
                require(after == snap and guest.hashes(tmp) == rec['efi'], 'changed reader files or medium')
                with (d/'run.json').open('x') as fp:
                    json.dump(rec | {'qemu_pid': pid, 'output': apfs.hash_bytes(after)}, fp, indent=2)
        print(case, 'captured only', pid, flush=True)
    return ledger


def compare(boots, arms):
    writer.compare(arms)
    mount.compare(boots, arms)
    for case in CASES:
        read, write = boots[case], arms[case]
        require(read['saved'] is write['reported_checked'] and read['eof'] is write['reported_checked'] and
                read['input'] == read['output'] == write['output'] and
                read['selected_xid'] == (6 if write['reported_checked'] else 4), 'receipt contradicted by cold mount')


def verify(ledger, *, replay):
    reserve()
    reader.reader.private(ROOT, ledger)
    require(ledger.name.startswith(PREFIX) and type(replay) is bool and
            {p.name for p in ledger.iterdir()} == set(CASES) | ({'verified.json'} if replay else set()),
            'unexpected feedback reader ledger')
    boots = {}
    for case in CASES:
        d = ledger/case
        hashes = writer.previous.files(d, reader.FILES)
        saved = json.loads((d/'run.json').read_bytes())
        pid, output = saved.pop('qemu_pid'), saved.pop('output')
        with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
            rec, snap, token = recipe(Path(tmp), case)
        require(saved == rec and output == rec['input'], 'wrong reader invocation or mutated output')
        boots[case] = mount.inspect(d, case, rec, snap, token) | {'logs': hashes, 'output': output, 'qemu_pid': pid}
        require(writer.previous.files(d, reader.FILES) == hashes, 'reader capture drift')
    content = json.dumps({'boots': boots, 'source': PIN}, sort_keys=True, indent=2)+'\n'
    compare(json.loads(content)['boots'], writers())
    p = ledger/'verified.json'
    if replay:
        require(p.resolve() == p and p.is_file() and p.stat().st_nlink == 1 and p.stat().st_uid == os.getuid() and
                p.stat().st_mode & 0o777 == 0o600 and p.read_bytes() == content.encode(), 'reader evidence drift')
    else:
        with p.open('x') as fp:
            fp.write(content)
    print('verified:', sha(p), flush=True)
    return json.loads(content)


def run(replay):
    return verify(replay.absolute() if replay else collect(), replay=bool(replay))
