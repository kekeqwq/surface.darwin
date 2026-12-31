"""One QEMU blkdebug EIO on the synthetic APFS descriptor write. No device arguments."""
import json
import os
import tempfile
import zlib
from pathlib import Path

import apfs
import virt_barrier as barrier
import virt_recover as reader
from r0 import require, sha
from sources import ROOT
from virt_ticket import block, c2, commit, data, guest, rng, store

WORK = ROOT/'build/darwin-barrier-a14c41ci'
CASES = ('full', 'global')
CONFIG = '''[inject-error]
event = "write_aio"
iotype = "write"
sector = "32800"
errno = "5"
once = "on"
'''
DRIVE = store.DRIVE.replace('file={private}', 'file=blkdebug:checkpoint.conf:{private}')
EXTRA = ('rw_cb', 'err_aio', 'err_req_status', 'enqueue_req_completion')


def recipe(d, case, token, *, cold):
    require(case in CASES and type(cold) is bool and sha(reader.REF) == reader.PIN, 'unknown injection fixture')
    ref = json.loads(reader.REF.read_text())['runs'][0]
    rec = barrier.recipe(WORK, d, case, token)
    require(rec['efi'] == ref['results']['efi'] and rec['argv'].count(store.DRIVE) == 1, 'not the exact reference guest')
    if cold:
        rec.pop('qemu_exit')
        rec['serial_tx'] = store.requests('bad-claim', token)
    else:
        with (d/'checkpoint.conf').open('x') as fp:
            fp.write(CONFIG)
        rec['argv'][rec['argv'].index(store.DRIVE)] = DRIVE
        for event in EXTRA:
            rec['argv'].extend(['-trace', 'enable=pci_nvme_'+event])
    return rec


def capture(ledger, case, token):
    barrier.private(WORK, ledger)
    require(case in CASES and ledger.name.startswith('ledger-io-'), 'only fixed interruption cases')
    before = commit.fresh()
    with c2.DataMedium(before) as medium:
        for cold in (False, True):
            d = ledger/(case+'-cold' if cold else case)
            d.mkdir(mode=0o700)
            rec = recipe(d, case, token, cold=cold)
            try:
                if cold:
                    cmd = store.bind_medium(rec['argv'], medium, before)
                    pid = guest.exchange(d, cmd, iter(rec['serial_tx']), readback=True)
                else:
                    cmd = rec['argv'].copy()
                    require(cmd.count(DRIVE) == 1 and cmd[cmd.index(DRIVE)-1] == '-drive' and
                            (d/'checkpoint.conf').read_text() == CONFIG and medium.snapshot() == before,
                            'wrong fresh disk or injection rule')
                    cmd[cmd.index(DRIVE)] = DRIVE.format(private=medium.checked_path())
                    pid = barrier.cut.interrupt(d, cmd, rec['serial_tx'], barrier=True)
                with (d/'run.json').open('x') as fp:
                    json.dump(rec | {'qemu_pid': pid}, fp, indent=2)
            finally:
                after = medium.snapshot()
                with (d/'snapshot.zlib').open('xb') as fp:
                    fp.write(zlib.compress(after, 1))
            require(rng.hashes(d, ticket=True) == rec['efi'] and medium.snapshot() == after, 'boot media changed')
            if cold:
                require(before == after, 'cold refusal changed the disk')
            else:
                image, bits = barrier.catalog.view(commit.inputs(WORK), after)
                require(bits.bit_count() == 17 and not bits & 4 and barrier.catalog.current(image) == barrier.BASE and
                        store.file_page(token, after) == 176, 'unexpected partial write; do not start second guest')
            print(d.name, pid, apfs.hash_bytes(after), flush=True)
            before = after


DIAGNOSTIC = 'qemu-system-aarch64: aio failed: Input/output error\ndisk1: I/O error.\n'


def expected_bus(case):
    """Every XNU command and completion, including the one failed 4 KiB write."""
    require(case in CASES, 'unknown fault arm')
    ops = barrier.commands(case)[:-1]
    require(len(ops) == 318 and ops[-1] == (1, 32800, 8), 'not the terminal NXSB transfer')
    lines = iter(data.bus_lines(ops))
    for cid in range(1, 323):
        yield next(lines)
        if cid > 4:
            yield next(lines)
            if ops[cid-5][0]:
                yield f"pci_nvme_rw_cb cid {cid} blk 'scratch'"
        status = 0
        if cid == 322:
            yield "pci_nvme_err_aio cid 322 err 'Input/output error' status 0x280"
            status = 0x280
        yield f'pci_nvme_enqueue_req_completion cid {cid} cqid {int(cid > 4)} dw0 0x0 dw1 0x0 status {status:#x}'
    yield 'pci_nvme_err_req_status cid 322 nsid 1 status 0x280 opc 0x1'
    require(next(lines, None) is None, 'extra commands')


def bus(case, early, body):
    require(not any(k in early for k in ('pci_nvme_write', 'pci_nvme_flush', 'pci_nvme_err_aio')) and
            all(' opc 0x2 ' in row for row in early.splitlines() if 'pci_nvme_io_cmd' in row) and
            [x for x in body.splitlines() if 'pci_nvme_' in x] == list(expected_bus(case)),
            'wrong error, command, completion or transfer after injected failure')
    return barrier.commands(case)[:-1]


def interrupted(d, case, token, before, after, rec):
    _, s, pcs = rec['inputs']
    cpu, early, body, entropy = barrier.start(d, token, before, rec, diagnostic=DIAGNOSTIC)
    ops = bus(case, early, body)
    writes, flushes = barrier.controller_io(cpu, s, ops)
    user = barrier.receipt(cpu, s, pcs, case, (WORK/'md0/root/boot.id').read_bytes(), failed_pair=True)
    def edge(tag):
        return f' PC={pcs["init_receipt"]:016x} X00={tag:016x} '
    during = cpu.split(edge(102))[1].split(edge(103))[0]
    require(during.count('pci_nvme_err_req_status cid 322 ') == 1 and
            during.count('pci_nvme_write ') == 13, 'failure not within synchronization call')
    seed = commit.inputs(WORK)
    # CID 322 was submitted but failed. It cannot be counted as a media update.
    require(commit.check_overlay(seed, before, after, ops[:-1]) == {165} and store.file_page(token, after) == 176,
            'changes outside completed writes')
    image, bits = barrier.catalog.view(seed, after)
    ck = barrier.catalog.ck
    require(bits.bit_count() == 17 and not bits & 4 and ck.header(image[4096:8192]) == (1, 5, ck.CPM, 0) and
            image[8192:12288] == seed[8192:12288] and ck.header(image[8192:12288]) == (1, 1, ck.NXSB, 0) and
            barrier.catalog.current(image) == barrier.BASE, 'failed pair visible or unexpected prior graph')
    return user | {'rng': entropy, 'input': apfs.hash_bytes(before), 'output': apfs.hash_bytes(after),
                   'submitted_writes': len(writes), 'completed_writes_ok': len(writes)-1, 'flushes': flushes,
                   'commands': len(ops), 'failed_cid': 322, 'failed_lba': 32800, 'status': 0x280,
                   'overlay_pages': bits.bit_count(), 'map_xid': 5, 'nxsb_page2_xid': 1, 'block0': barrier.BASE,
                   'host_signal': 'SIGKILL', 'successor_published': False}


def cold_refusal(d, token, before, after, rec):
    report, s, pcs = rec['inputs']
    cpu = block.unique_entries((d/'cpu.log').read_text())
    log = (d/'serial.log').read_bytes().decode('ascii', 'replace').replace('\r', '')
    require('TCG-TICKET: generation 0\nTCG-RNG:' in log and log.count('TCG-TICKET:') == 1 and
            token not in log and before == after and 'virtio_blk_handle_write' not in cpu and
            not any(data.records(cpu, s, name) for name in (barrier.ticket.EVENT, barrier.ticket.IN, barrier.ticket.OUT,
                    barrier.ticket.FINISH, commit.FENCE, '_reboot')), 'stale declaration or unexpected publication')
    entropy = rng.check_boot(log, cpu, report, s, ticket=True)
    result, _ = store.verify_boot('bad-claim', log, cpu, WORK, before, after, rec['inputs'], token, None,
                                  cycle=False, cold_loss=True)
    store.user_io(cpu, s, pcs, 'bad-claim', 176)
    return result | {'rng': entropy, 'store_events': data.records(cpu, s, commit.EVENT), 'reads': 292}


def compare(arms):
    require(set(arms) == {'full', 'global', 'full-cold', 'global-cold'} and
            len({r['qemu_pid'] for r in arms.values()}) == 4, 'not four independent processes')
    for mode, case in enumerate(CASES, 2):
        row, cold = arms[case], arms[case+'-cold']
        require(row['input'] == '6ace667147e1669a6040b1ca01e48a312fcfcb5b57785d59fad652f8ff949c28' and
                row['input'] != row['output'] == cold['input'] == cold['output'] and
                row['logs']['snapshot.zlib'] == cold['logs']['snapshot.zlib'] and
                row['logs']['checkpoint.conf'] == apfs.hash_bytes(CONFIG.encode()) and
                'checkpoint.conf' not in cold['logs'], 'wrong fresh disk, rule or cold snapshot')
        require((row['commands'], row['submitted_writes'], row['completed_writes_ok'], row['flushes'],
                 row['failed_cid'], row['failed_lba'], row['status']) == (318, 19, 18, 2, 322, 32800, 0x280) and
                row['receipts'] == [[102, mode, 1, 1], [103, mode, 1, 0]] and
                row['ioctls'] == [51]*(case == 'full')+[0x80186416]*2 and
                row['host_signal'] == 'SIGKILL' and row['successor_published'] is False and
                (row['overlay_pages'], row['map_xid'], row['nxsb_page2_xid'], row['block0']) == (17, 5, 1, barrier.BASE),
                'not the single checkpoint error and zero application return')
        require(cold['store_events'] == [[1, 1, 15, 292], [2, 0, 0, 0], [3, 0, 0, 1]] and
                (cold['reads'], cold['writes'], cold['flushes']) == (292, 0, 0) and cold['controller_stopped'] is True,
                'not an isolated cold refusal')


def verify(ledger, *, replay):
    barrier.private(WORK, ledger)
    require(ledger.name.startswith('ledger-io-'), 'not an injection ledger')
    token = None
    arms = {}
    for case in CASES:
        before = commit.fresh()
        for cold in (False, True):
            name = case+'-cold' if cold else case
            d = ledger/name
            paths = ['run.json', 'serial.log', 'cpu.log', 'snapshot.zlib']+['checkpoint.conf']*(not cold)
            require(d.resolve() == d and d.stat().st_uid == os.getuid() and d.stat().st_mode & 0o777 == 0o700 and
                    all((d/k).resolve() == d/k and (d/k).is_file() and (d/k).stat().st_nlink == 1 and
                        (d/k).stat().st_uid == os.getuid() for k in paths), 'wrong injection files')
            saved = json.loads((d/'run.json').read_text())
            pid = saved.pop('qemu_pid')
            if token is None:
                token = saved['serial_tx'][1].removeprefix('br2 ')
            with tempfile.TemporaryDirectory(dir=WORK) as tmp:
                rec = recipe(Path(tmp), case, token, cold=cold)
            require(type(pid) is int and pid > 0 and saved == rec and rng.hashes(d, ticket=True) == rec['efi'] and
                    (not (d/'checkpoint.conf').exists() if cold else (d/'checkpoint.conf').read_text() == CONFIG),
                    'injection configuration or boot drift')
            after = store.read_snapshot(d/'snapshot.zlib')
            row = (cold_refusal(d, token, before, after, rec) if cold else
                   interrupted(d, case, token, before, after, rec))
            arms[name] = row | {'qemu_pid': pid, 'logs': {k: sha(d/k) for k in paths}}
            before = after
    content = json.dumps({'boots': arms, 'efi': rec['efi']}, indent=2, sort_keys=True)+'\n'
    compare(json.loads(content)['boots'])
    path = ledger/'verified.json'
    if replay:
        require(path.resolve() == path and path.read_text() == content, 'injection evidence drift')
    else:
        with path.open('x') as fp:
            fp.write(content)
    print('verified:', sha(path))


def run(replay):
    d = replay.resolve(strict=True) if replay else Path(tempfile.mkdtemp(prefix='ledger-io-', dir=WORK))
    print('ledger:', d, flush=True)
    if not replay:
        token = os.urandom(8).hex()
        for case in CASES:
            capture(d, case, token)
    verify(d, replay=bool(replay))
