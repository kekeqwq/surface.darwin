"""Bounded QEMU-only post-rename persistence comparison. No disk or program CLI."""
import json
import os
import shutil
import struct
import tempfile
import zlib
from pathlib import Path

import apfs
import virt_ticket as ticket
import virt_ticket_catalog as catalog
import virt_ticket_cut as cut
from r0 import require, sha
from sources import ROOT
from virt_ticket import block, c2, commit, data, guest, rng, store

CASES = ('control', 'file', 'full', 'global')


def private(work, d):
    require(os.geteuid() and shutil.disk_usage(ROOT).free > 12 << 30 and work.parent == ROOT/'build' and
            work.name.startswith('darwin-barrier-') and d.parent == work and d.name.startswith('ledger-') and
            all(p.resolve() == p and p.stat().st_uid == os.geteuid() and p.stat().st_mode & 0o777 == 0o700
                for p in (work, d)), 'not a private barrier fixture')


def recipe(work, d, case, token):
    rec = ticket.recipe(work, d, barrier=True)
    require('-no-reboot' not in rec['argv'] and token.encode() not in commit.inputs(work) and
            all(token.encode() not in (d/'synthetic'/p).read_bytes() for p in rec['efi']), 'wrong guest or challenge')
    rec['argv'].append('-no-reboot')
    tx = store.requests('create', token)[:2]
    tx[1] = 'br'+str(CASES.index(case))+' '+token
    return rec | {'serial_tx': tx, 'qemu_exit': -9}


def capture(work, ledger, token):
    private(work, ledger)
    before = commit.fresh()
    require(token.encode() not in before, 'challenge already present')
    fixed = None
    for case in CASES:
        d = ledger/case
        d.mkdir(mode=0o700)
        rec = recipe(work, d, case, token)
        fixed = fixed or rec['efi']
        require(fixed == rec['efi'], 'cross-arm EFI drift')
        with c2.DataMedium(before) as medium:
            cmd = store.bind_medium(rec['argv'], medium, before)
            pid = cut.interrupt(d, cmd, rec['serial_tx'], barrier=True)
            after = medium.snapshot()
            require(rng.hashes(d, ticket=True) == fixed and medium.snapshot() == after, 'unstable arm')
            with (d/'run.json').open('x') as fp:
                fp.write(json.dumps(rec | {'qemu_pid': pid}, indent=2)+'\n')
            with (d/'snapshot.zlib').open('xb') as fp:
                fp.write(zlib.compress(after, 1))
        print(case, 'captured', pid, flush=True)


# Logical APFS pages, ordered by actual requests, not by XID or address.
RANGES = [(151, 2), (177, 4), (181, 3), (23, 4), (1, 1), (137, 1), (2, 1)]
META = ('full', 'global')
BASE = {'xid': 4, 'catalog_xid': 3, 'catalog_page': 167, 'records': 13,
        'saved': False, 'temporary': False, 'extents': [[165, 1, 17]]}
PAIR = {'xid': 5, 'catalog_xid': 5, 'catalog_page': 178, 'records': 17,
        'saved': True, 'temporary': False, 'extents': [[165, 1, 17], [176, 1, 18]]}


def commands(case):
    require(case in CASES, 'unknown arm')
    ops = cut.prefix()
    if case in META:
        for page, n in RANGES:
            ops.extend([(1, commit.FIRST+(page+2)*8, n*8), (1, commit.FIRST+8, 8)])
    return ops


def check_bus(case, early, body):
    ops = commands(case)
    require(not any(k in early for k in ('pci_nvme_write', 'pci_nvme_flush')) and
            all(' opc 0x2 ' in row for row in early.splitlines() if 'pci_nvme_io_cmd' in row) and
            [row for row in body.splitlines() if 'pci_nvme_' in row] == list(data.bus_lines(ops)),
            'wrong command sequence for '+case)
    return ops


def program_path(case, *, failed_pair=False):
    require(type(failed_pair) is bool and (not failed_pair or case in META), 'not a checkpoint write')
    pair = ['_native_ufs_store_write', '_sp11_nvme_write']*2
    req = [data.REQUEST, data.DIRECT]
    batch = req+pair
    # A failed terminal NXSB write must not cause the associated bitmap publication.
    metadata = batch*6+['_VNOP_IOCTL']+(batch[:-2] if failed_pair else batch)+['_VNOP_IOCTL']
    middle = {'control': ['_getpid'], 'file': ['_fsync', '_fsync_common', '_VNOP_FSYNC'],
              'full': ['_sys_fcntl', '_sys_fcntl_nocancel', '_VNOP_IOCTL']+metadata,
              'global': ['_sync', '_sync_callback', '_VFS_SYNC']+metadata+['_sync_callback', '_VFS_SYNC', '_sync_callback']}
    return (['_open']*3+['_VNOP_IOCTL', '_write', '_fsync', '_fsync_common', '_VNOP_FSYNC']+req*4+pair+
            ['_sys_close', '_VNOP_FSYNC', '_rename', '_open', '_open', 'init_receipt']+middle[case]+
            ['init_receipt', '_sys_close', '_write', '_cnwrite'])


def check_rows(rows, boot_id, case):
    mode = CASES.index(case)
    base = guest.trace.bootstrap_receipts(boot_id, 1)[:-4]
    lo, hi = struct.unpack('<QQ', boot_id)
    base += [('init_receipt', (0x40, n, 1, lo, hi, 0, 0, 0)) for n in range(1, len(rows)-11)]
    base += [('init_receipt', r+(0,)*4) for r in ((0x60, 1, 1, 1), (0x66, mode, 1, 1), (0x67, mode, 1, 0))]
    require(len(rows) >= 14 and rows == base, 'unexpected EL0 receipt, descriptor, status or timer sequence')
    return [list(r[:4]) for _, r in rows[-2:]]


def receipt(cpu, s, pcs, case, boot_id, *, failed_pair=False):
    rows = guest.trace.user_rows(cpu, pcs)
    receipts = check_rows(rows, boot_id, case)
    names = {v: k for k, v in (s | pcs).items()}
    window = cpu.rsplit(f' PC={pcs["init_receipt"]:016x} ', 3)
    require(len(window) == 4, 'missing file boundaries')
    tail = f' PC={pcs["init_receipt"]:016x} '.join(window[1:])
    path = [names.get(int(x[:16], 16)) for x in tail.split(' PC=')[1:]]
    require(path == program_path(case, failed_pair=failed_pair) and 'PSTATE=' in tail.rsplit(' PC=', 1)[-1],
            'unexpected file, barrier or close path: '+case)
    before, during, after = window[1:]
    commit.marker_transfer(before, {176}, True)
    require([r[2:] for r in data.records(before, s, data.REQUEST)][-1:] == [(1408, 8)] and
            [r[2:] for r in data.records(during, s, data.REQUEST)] ==
            [(p*8, n*8) for p, n in RANGES]*(case in META) and 'pci_nvme_' not in after,
            'wrong logical page requests or late I/O')
    sync = data.records(tail, s, '_VNOP_FSYNC')
    ioctl = data.records(during, s, '_VNOP_IOCTL')
    require(len({r[0] for r in sync}) == 1 and [r[1] for r in sync] == [1, 2]+[1]*(case == 'file') and
            [r[1] for r in ioctl] == [51]*(case == 'full')+[0x80186416, 0x80186416]*(case in META) and
            (case != 'full' or ioctl[0][0] == sync[0][0]) and
            (case not in META or ioctl[-1][0] == ioctl[-2][0] != sync[0][0]) and
            [r[1] for r in data.records(during, s, '_VFS_SYNC')] == [2, 2]*(case == 'global'),
            'wrong vnode, synchronization request or wait mode')
    return {'el0': len(rows), 'receipts': receipts, 'ioctls': [r[1] for r in ioctl]}


def start(d, token, before, rec, *, diagnostic=''):
    require(rng.hashes(d, ticket=True) == rec['efi'], 'changed EFI')
    log = (d/'serial.log').read_bytes().decode('ascii', 'replace').replace('\r', '')
    cpu = block.unique_entries((d/'cpu.log').read_text())
    report, s, _ = rec['inputs']
    observed = guest.trace.verify_startup(log, cpu, report, s, guest.INIT, True)
    entropy = rng.check_boot(log, cpu, report, s, ticket=True)
    prompt = guest.trace.PROMPT
    reply = (prompt+'df\n/  hfs  root_device  ro\n/System/Volumes/Data  apfs  /dev/disk1s1  rw\n'+
             prompt+rec['serial_tx'][1]+'\n'+diagnostic+'barrier returned; descriptor closed')
    forbidden = (ticket.FINISH, ticket.OUT, commit.STOP, '_unmount', '_safedounmount', '_VFS_UNMOUNT', '_panic',
                 '_reboot', '_cycle_action', '_cycle_invoke', '_load_dylinker', '_native_ufs_store_write_cached',
                 '_sp11_nvme_probe_ecam')
    require(not set(forbidden).intersection(observed) and 'panic(cpu' not in log and 'virtio_blk_handle_write' not in cpu
            and log.count(prompt) == 2 and log.count(token) == 1 and log.endswith((reply, reply+'\n')) and
            log.count('TCG-TICKET:') == 1 and 'TCG-TICKET: generation 0\nTCG-RNG:' in log,
            'not the new-guest post-close interruption')
    def pc(k):
        return f' PC={s[k]:016x} '
    early, body = cpu.split(pc(commit.BEGIN))
    require(data.records(cpu, s, ticket.IN) == [struct.unpack('<4Q', ticket.window(before))] and
            data.records(cpu, s, ticket.EVENT) == [(1, 0, 1, 292)] and
            data.records(cpu, s, commit.EVENT) == [(1, 1, 0, 292)] and
            [r[1:] for r in data.records(cpu, s, commit.FENCE)] == [(7, 0, 1)] and
            body.index(pc(ticket.IN)) < body.index(pc(ticket.EVENT)) < body.index(pc(commit.FENCE)) < body.index(pc('_mount'))
            and body.split(pc(ticket.IN))[0].count('pci_nvme_read ') == 292, 'store qualification')
    parts = cpu.split(pc(apfs.EVENT))
    require(data.records(cpu, s, apfs.EVENT) == [(1, 0, 0, 0), (2, 144, 144, 1), (3, c2.MD_SIZE, commit.SIZE, 1),
            (4, 1, 1, 1), (10, 1, 1, 0), (5, 1, 1, 0), (6, 0, 0, 1), (7, 1, 1, 1), (8, 0, 1, 0),
            (9, 0, 0, 3), (11, 0, 0, 0)], 'wrong marker or APFS lifecycle')
    apfs.marker_io(parts[8], parts[9], s, True)
    commit.marker_transfer(parts[8], {165}, True)
    return cpu, early, body, entropy


def controller_io(cpu, s, ops):
    writes = [(b, n) for op, b, n in ops if op == 1]
    flushes = ops.count((0, 0, 0))
    require([r[1:3] for r in data.records(cpu, s, '_sp11_nvme_write')] == writes and
            len(data.records(cpu, s, '_sp11_nvme_flush')) == flushes, 'controller writes or flushes')
    return writes, flushes


def inspect(work, d, case, token, before, after, rec):
    _, s, pcs = rec['inputs']
    cpu, early, body, entropy = start(d, token, before, rec)
    ops = check_bus(case, early, body)
    writes, flushes = controller_io(cpu, s, ops)
    user = receipt(cpu, s, pcs, case, (work/'md0/root/boot.id').read_bytes())
    seed = commit.inputs(work)
    require(commit.check_overlay(seed, before, after, ops) == {165} and store.file_page(token, after) == 176,
            'wrong marker or file')
    image, bits = catalog.view(seed, after)
    base = catalog.current(image)
    pair = catalog.next_pair(image) if case in META else None
    require(base == BASE and pair == (PAIR if case in META else None) and not bits & 1 and
            image[165*4096:166*4096] == seed[165*4096:166*4096].replace(b'Denali-Memory-1\n', commit.MARKER),
            'unexpected block 0 view, marker or descriptor pair')
    return user | {'block0': base, 'written_pair': pair, 'overlay_pages': bits.bit_count(), 'rng': entropy,
                   'commands': len(ops), 'writes': len(writes), 'flushes': flushes, 'host_signal': 'SIGKILL',
                   'input': apfs.hash_bytes(before), 'output': apfs.hash_bytes(after), 'page': 176,
                   'unmount_entered': False, 'controller_stopped': False, 'successor_published': False}


def compare(arms):
    require(set(arms) == set(CASES) and len({r['qemu_pid'] for r in arms.values()}) == len(CASES) and
            arms['control']['output'] == arms['file']['output'], 'wrong arms, shared process or fsync changed bytes')
    for i, case in enumerate(CASES):
        row = arms[case]
        meta = case in META
        require(row['input'] == '6ace667147e1669a6040b1ca01e48a312fcfcb5b57785d59fad652f8ff949c28' and
                row['receipts'] == [[102, i, 1, 1], [103, i, 1, 0]] and row['block0'] == BASE and
                row['written_pair'] == (PAIR if meta else None) and row['overlay_pages'] == 2+16*meta and
                (row['commands'], row['writes'], row['flushes']) == (305+14*meta, 6+14*meta, 2) and
                not (row['unmount_entered'] or row['controller_stopped'] or row['successor_published']),
                'inconsistent interruption: '+case)


def verify(work, ledger, *, replay):
    private(work, ledger)
    require(type(replay) is bool and ledger.name.startswith('ledger-barrier-'), 'not a barrier ledger')
    before, arms = commit.fresh(), {}
    fixed = token = None
    for case in CASES:
        d = ledger/case
        paths = ('run.json', 'cpu.log', 'serial.log', 'snapshot.zlib')
        require(d.resolve() == d and d.stat().st_uid == os.geteuid() and d.stat().st_mode & 0o777 == 0o700 and
                all((d/k).is_file() and not (d/k).is_symlink() and (d/k).stat().st_nlink == 1 and
                    (d/k).stat().st_uid == os.geteuid() for k in paths), 'not independent case files')
        saved = json.loads((d/'run.json').read_text())
        pid = saved.pop('qemu_pid')
        if case == 'control':
            token = saved['serial_tx'][1].removeprefix('br0 ')
        with tempfile.TemporaryDirectory(dir=work) as tmp:
            rec = recipe(work, Path(tmp), case, token)
        fixed = fixed or rec['efi']
        require(type(pid) is int and pid > 0 and saved == rec and fixed == rec['efi'],
                'wrong boot recipe or interruption: '+case)
        after = store.read_snapshot(d/'snapshot.zlib')
        result = inspect(work, d, case, token, before, after, rec)
        arms[case] = result | {'qemu_pid': pid, 'logs': {k: sha(d/k) for k in paths}}
    compare(arms)
    content = json.dumps({'boots': arms, 'efi': fixed}, sort_keys=True, indent=2)+'\n'
    path = ledger/'verified.json'
    if replay:
        require(not path.is_symlink() and path.read_text() == content, 'barrier evidence drift')
    else:
        with path.open('x') as fp:
            fp.write(content)
    print('verified:', sha(path))


def run(workspace, replay):
    if replay:
        d = replay.resolve(strict=True)
        verify(d.parent, d, replay=True)
        return
    work = Path(tempfile.mkdtemp(prefix='darwin-barrier-', dir=ROOT/'build'))
    print('work:', work, flush=True)
    store.build(workspace.resolve(strict=True)/'out', work, cycle=True, rng=True, ticket=True, barrier=True)
    d = Path(tempfile.mkdtemp(prefix='ledger-barrier-', dir=work))
    print('ledger:', d, flush=True)
    capture(work, d, os.urandom(8).hex())
    verify(work, d, replay=False)