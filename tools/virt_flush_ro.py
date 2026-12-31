"""Cold-mount the two fixed third-Flush snapshots on independent read-only data devices."""
import json
import os
import shutil
import tempfile
from pathlib import Path

import apfs
import virt_detach_mount as mount
import virt_flush_verify as writer
from r0 import require, sha
from virt_detach_io import c2, commit, guest, reserve, store
from virt_detach_ro import FILES, ROOT, SLOT, reader
from virt_flush_io import CASES, WORK, detach

SOURCE = WORK/'ledger-last-flush-7d11523z'
PIN = 'bf7451b849da1acc751bcd0a32518cd6ac9bffd5df87d63c3c451c400158d382'
PREFIX = 'ledger-last-flush-ro-'


def writers():
    writer.io.private(SOURCE)
    p = SOURCE/'verified.json'
    raw = writer.private_bytes(p)
    require(apfs.hash_bytes(raw) == PIN, 'unverified last-Flush outputs')
    result = json.loads(raw)
    require(result['reference'] == writer.io.PIN and result['comparison']['user_page_identical'] is True and
            result['controls'] == writer.CONTROL and sha(SOURCE/'controls.json') == result['controls_sha256'],
            'wrong writer or contents')
    writer.compare(result['boots'])
    return result['boots']


def recipe(tmp, case):
    require(case in CASES and sha(reader.READER_REF) == reader.READER_PIN, 'only the original cold reader')
    d = SOURCE/case
    row = writers()[case]
    require(detach.files(d, writer.FILES) == row['logs'], 'different writer capture')
    snap = store.read_snapshot(d/'snapshot.zlib')
    token = json.loads((d/'run.json').read_bytes())['serial_tx'][1].removeprefix('put ')
    require(apfs.hash_bytes(snap) == row['output'] and store.file_page(token, snap) == 176 and
            commit.inputs(WORK) == commit.inputs(ROOT), 'unrecognized image, file or seed')
    for name, pin in reader.PINS.items():
        p = ROOT/'virt-commit'/name
        require(p.resolve() == p and sha(p) == pin, 'modified reader')
    inputs = store.stage(tmp, ROOT, 'reopen', snap, recover=True)
    cmd = store.command_template(tmp, inputs)
    require(cmd.count(store.DRIVE) == cmd.count('-no-reboot') == 1 and cmd.count('-drive') == 4 and
            cmd[cmd.index(store.DRIVE)-1] == '-drive', 'not the synthetic reader')
    cmd[cmd.index(store.DRIVE)] = SLOT
    cmd.extend(['-icount', 'shift=3,align=off,sleep=on'])
    efi = guest.hashes(tmp)
    prev = json.loads(reader.READER_REF.read_bytes())['results']['boots']['full']['efi']
    adt = 'EFI/UniXNU/Payloads/kernel.macho.adt'
    require(adt in efi and efi | {adt: prev[adt]} == prev and
            inputs[0]['store_claim'] == writer.audit.ticket.window(snap).hex() and 'tcgcommit=2' in inputs[0]['args']
            and 'data-reset' not in inputs[0]['args'] and not any('blkdebug' in v or 'pci-testdev' in v for v in cmd)
            and token not in str(cmd) and token.encode() not in commit.inputs(ROOT) and
            all(token.encode() not in (tmp/'synthetic'/p).read_bytes() for p in efi) and
            reader.TX == ['df', 'get', 'df', 'job', 'ticks'], 'wrong FAT, reader challenge or read-only claim')
    return {'inputs': list(inputs), 'efi': efi, 'argv': cmd, 'serial_tx': reader.TX,
            'input': row['output'], 'source': PIN}, snap, token


def checked_requests(tmp):
    for tx in reader.TX:
        require(shutil.disk_usage(ROOT).free > 12 << 30 and (tmp/'cpu.log').stat().st_size < 16 << 20,
                'disk or trace limit during fixed reader dialogue')
        yield tx


def collect():
    reserve()
    os.umask(0o077)
    ledger = Path(tempfile.mkdtemp(prefix=PREFIX, dir=ROOT))
    reader.private(ROOT, ledger)
    print('ledger:', ledger, flush=True)
    for case in CASES:
        reserve()
        d = ledger/case
        d.mkdir(mode=0o700)
        with tempfile.TemporaryDirectory(dir=d) as stage:
            tmp = Path(stage)
            rec, snapshot, _ = recipe(tmp, case)
            with c2.DataMedium(snapshot) as medium:
                cmd = rec['argv'].copy()
                require(type(medium) is c2.DataMedium and medium.snapshot() == snapshot and cmd.count(SLOT) == 1
                        and cmd[cmd.index(SLOT)-1] == '-drive' and rec['source'] == PIN, 'not a read-only clone')
                cmd[cmd.index(SLOT)] = SLOT.format(private=medium.checked_path())
                try:
                    pid = guest.exchange(tmp, cmd, checked_requests(tmp), readback=True)
                finally:
                    for name in ('serial.log', 'cpu.log'):
                        if (tmp/name).exists():
                            (tmp/name).rename(d/name)
                after = medium.snapshot()
                require(shutil.disk_usage(ROOT).free > 12 << 30 and after == snapshot and
                        guest.hashes(tmp) == rec['efi'], 'space limit, modified reader inputs or disk')
                with (d/'run.json').open('x') as fp:
                    json.dump(rec | {'qemu_pid': pid, 'output': apfs.hash_bytes(after)}, fp, indent=2)
        print(case, 'reader captured only', pid, flush=True)
    return ledger


def compare(boots, arms):
    writer.compare(arms)
    require(set(boots) == set(CASES) and len({r['qemu_pid'] for r in [*boots.values(), *arms.values()]}) == 4,
            'not independent guests')
    for k in CASES:
        r = boots[k]
        require(type(r['qemu_pid']) is int and r['qemu_pid'] > 0 and r['ticks'] >= 5 and
                r['input'] == r['output'] == arms[k]['output'] and r['read_only'] is r['saved'] is r['eof'] is True and
                r['temporary'] is False and r['bytes_verified'] == 4096 and r['ram_read'] == [[1408, 8]] and
                (r['reads_before_controller'], r['reads'], r['writes'], r['flushes'], r['unmount_flags']) ==
                (98, 304, 0, 0, 0) and r['store_events'] == [[1, 2, 0, 292], [2, 6, 0, 0], [3, 0, 0, 1]] and
                r['preload'] == [list(v) for v in mount.RANGES['clean']] and r['overlay_pages'] == 31 and
                tuple(r[x] for x in ('largest_xid', 'selected_xid', 'best_at', 'desc', 'data_index')) == (6, 6, 3, 2, 18)
                and r['superblock_xid'] == arms[k]['block0']['xid'] == 6, 'not a verified read-only XID 6 mount')
    a, b = (boots[k]['efi'] for k in CASES)
    require(set(a) == set(b) and {k for k in a if a[k] != b[k]} <= {'EFI/UniXNU/Payloads/kernel.macho.adt'},
            'reader inputs differ outside ADT')


def verify(ledger, *, replay):
    reserve()
    reader.private(ROOT, ledger)
    require(ledger.name.startswith(PREFIX) and type(replay) is bool and {p.name for p in ledger.iterdir()} ==
            set(CASES) | ({'verified.json'} if replay else set()), 'unexpected reader ledger')
    boots = {}
    for case in CASES:
        d = ledger/case
        hashes = detach.files(d, FILES)
        saved = json.loads((d/'run.json').read_bytes())
        pid, output = saved.pop('qemu_pid'), saved.pop('output')
        with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
            rec, snap, token = recipe(Path(tmp), case)
        require(saved == rec and output == rec['input'], 'wrong reader or changed disk')
        # Both writer graphs predict the same XID 6 shape. Require the actual
        # disk1 selection, file read and EOF; no result is borrowed from another run.
        boots[case] = mount.inspect(d, 'clean', rec, snap, token) | {'qemu_pid': pid, 'output': output, 'logs': hashes}
        require(detach.files(d, FILES) == hashes, 'raw capture drift')
    content = json.dumps({'boots': boots, 'source': PIN}, sort_keys=True, indent=2)+'\n'
    compare(json.loads(content)['boots'], writers())
    p = ledger/'verified.json'
    if replay:
        require(writer.private_bytes(p) == content.encode(), 'reader result changed')
    else:
        with p.open('x') as fp:
            fp.write(content)
    print('verified:', sha(p), flush=True)
    return json.loads(content)


def run(replay):
    return verify(replay.absolute() if replay else collect(), replay=bool(replay))
