"""Check the new reader's actual APFS selection and file syscalls, not just the writer graph."""
import json
import tempfile
from pathlib import Path

import apfs
import virt_detach_ro as ro
from r0 import require, sha
from virt_detach_io import CASES, commit, data, guest, store
from virt_ticket import block

RANGES = {'eio': [(0, 1), (1, 1), (3, 1), (25, 4), (139, 1), (153, 2), (167, 1), (178, 8)],
          'clean': [(0, 1), (1, 1), (2, 5), (25, 8), (139, 2), (153, 4), (167, 1), (178, 11)]}
# largest xid, selected xid, position, descriptor index, data index
CHOICE = {'eio': (5, 4, 7, 6, 10), 'clean': (6, 6, 3, 2, 18)}


def selection(log, case):
    require(case in CASES, 'not a detach snapshot')
    high, best, at, desc, data_index = CHOICE[case]
    lines = [line for line in log.splitlines() if 'disk1 ' in line and
             any(tag in line for tag in ('checkpoint search:', 'stable checkpoint indices:', 'reloading after'))]
    require(lines == [f'nx_mount:1506: disk1 checkpoint search: largest xid {high}, best xid {best} @ {at}',
                      f'nx_mount:1533: disk1 stable checkpoint indices: desc {desc} data {data_index}'],
            'not the expected disk1 checkpoint search and selection')
    return {'largest_xid': high, 'selected_xid': best, 'best_at': at, 'desc': desc, 'data_index': data_index}


def preload(case, bits):
    """Every occupied page once, following the two overlay bookkeeping pages."""
    require(case in CASES and 0 < bits < 1 << commit.PAGES, 'invalid overlay')
    ranges = [(0, 1), (1, 1)]
    for i in range(commit.PAGES):
        if bits >> i & 1:
            start, length = ranges[-1]
            if start >= 2 and start+length == i+2 and length < 32:
                ranges[-1] = start, length+1
            else:
                ranges.append((i+2, 1))
    require(ranges == RANGES[case], 'changed overlay coverage')
    return ranges


def bus(early, body, mounted, ranges):
    prefix = commit.prefix_ops()
    reads = [(2, commit.FIRST+p*8, count*8) for p, count in ranges]
    ops = prefix+prefix[:2]+reads+prefix[:2]
    require('pci_nvme_' not in mounted and not any(k in early for k in ('pci_nvme_write', 'pci_nvme_flush')) and
            all(' opc 0x2 ' in line for line in early.splitlines() if 'pci_nvme_io_cmd' in line) and
            [line for line in body.splitlines() if 'pci_nvme_' in line] == list(data.bus_lines(ops)),
            'not the exact read-only preload or late I/O')
    return len(ops)


def inspect(d, case, rec, snap, token):
    report, s, pcs = rec['inputs']
    log = (d/'serial.log').read_bytes().decode('ascii', 'replace').replace('\r', '')
    cpu = block.unique_entries((d/'cpu.log').read_text())
    observed = guest.trace.verify_startup(log, cpu, report, s, guest.INIT, True)
    denied = (commit.FENCE, '_sp11_nvme_write', '_sp11_nvme_flush', '_native_ufs_store_write',
              '_native_ufs_store_write_cached', '_native_ufs_store_sync', '_sp11_nvme_probe_ecam', data.DIRECT,
              '_fsync', '_rename', '_unlink', '_panic', '_panic_with_options', '_panic_trap_to_debugger',
              '_load_dylinker', '_cs_invalid_page')
    require(not set(denied).intersection(observed) and token not in log and 'virtio_blk_handle_write' not in cpu and
            'pci_nvme_err_' not in cpu and 'I/O error' not in log and log.count('UEFI firmware (version ') == 1 and
            log.count('mount-complete volume TCGData, requested by: init (pid 1)') == 1, 'unsafe cold boot')
    chosen = selection(log, case)
    found = case == 'clean'
    # Existing dialogue checker has two response shapes: saved or absent.
    ticks = ro.reader.console(log, 'full' if found else 'control')
    image, bits = ro.writer.barrier.catalog.view(commit.inputs(ro.ROOT), snap)
    graph = ro.writer.barrier.catalog.current(image)
    require(graph['xid'] == chosen['selected_xid'] and graph['saved'] == found, 'live selection differs from graph')
    ranges = preload(case, bits)

    def pc(k):
        return f' PC={s[k]:016x} '

    early, tail = cpu.split(pc(commit.BEGIN))
    body, mounted = tail.split(pc('_mount'))
    count = bus(early, body, mounted, ranges)
    state = data.records(cpu, s, commit.EVENT)
    require(state == [(1, 2, 0, 292), (2, 6, 0, 0), (3, 0, 0, 1)] and
            [v[:2] for v in data.records(cpu, s, '_native_ufs_store_read')] == ranges and
            body.split(pc(commit.EVENT))[0].count('pci_nvme_read ') == 292 and
            data.records(cpu, s, apfs.EVENT) == [(1, 0, 0, 0), (2, 144, 144, 1), (3, ro.c2.MD_SIZE, commit.SIZE, 1),
                (4, 1, 1, 1), (10, 1, 1, 0), (5, 1, 1, 0), (6, 0, 0, 1), (7, 1, 1, 0), (8, 0, 0, 0),
                (9, 0, 0, 6), (11, 0, 0, 0), (12, 0, 0, 0)], 'wrong read-only mount, marker, preload or stop')
    parts = cpu.split(pc(apfs.EVENT))
    apfs.marker_io(parts[8], parts[9], s, False)
    rows = guest.trace.user_rows(cpu, pcs)
    store.receipts(rows, 'reopen' if found else 'empty', token, (ro.ROOT/'md0/root/boot.id').read_bytes(), ticks)

    def edge(code):
        return f' PC={pcs["init_receipt"]:016x} X00={code:016x} '

    _, user = mounted.split(edge(0x60))
    window, tail = user.split(edge(0x61 if found else 0x64))
    names = {v: k for k, v in (s | pcs).items()}
    calls = [names.get(int(x[:16], 16)) for x in window.split(' PC=')[1:]]
    require(calls == ['_open', '_open']+(['_read', data.REQUEST, '_read', '_sys_close'] if found else ['_getpid'])
            and [r[2:] for r in data.records(window, s, data.REQUEST)] == [(1408, 8)]*found,
            'wrong name lookup or RAM page read')
    detach, late = tail.split(edge(0x62))
    path = ['_unmount', '_mac_mount_check_umount', '_safedounmount', '_dounmount', '_VFS_UNMOUNT',
            apfs.EVENT, commit.STOP, commit.EVENT, commit.EVENT, '_statfs64']
    actual = [names.get(int(x[:16], 16)) for x in detach.split(' PC=')[1:]]
    safe, = data.records(cpu, s, '_safedounmount')
    do, = data.records(cpu, s, '_dounmount')
    vfs, = data.records(cpu, s, '_VFS_UNMOUNT')
    mac, = data.records(cpu, s, '_mac_mount_check_umount')
    require([k for k in actual if k in path] == path and safe[0] and safe[1] == 0 and
            safe[:3] == vfs[:3] and do == (safe[0], 0, 1, safe[2]) and mac[:2] == (safe[2], safe[0]) and
            not data.records(late, s, data.REQUEST) and pc('_wait4') in late and pc('_execve') in late and
            edge(0x40) in late, 'unsafe or incomplete detach or no post-stop liveness')
    return chosen | {'superblock_xid': graph['xid'], 'read_only': True, 'saved': found, 'temporary': False,
                     'bytes_verified': 4096*found, 'eof': found, 'ram_read': [[1408, 8]]*found, 'el0': len(rows),
                     'reads': count, 'writes': 0, 'flushes': 0, 'store_events': state, 'unmount_flags': 0,
                     'ticks': ticks, 'input': rec['input'], 'efi': rec['efi'], 'preload': ranges,
                     'reads_before_controller': early.count('pci_nvme_read '), 'overlay_pages': bits.bit_count()}


def compare(boots, writers):
    require(set(boots) == set(writers) == set(CASES) and
            len({b['qemu_pid'] for b in [*boots.values(), *writers.values()]}) == 4, 'not four fresh guests')
    for case, row in boots.items():
        saved = case == 'clean'
        require(type(row['qemu_pid']) is int and row['qemu_pid'] > 0 and row['reads_before_controller'] == 98 and
                row['ticks'] >= 5 and row['input'] == row['output'] == writers[case]['output'] and row['read_only'] is True and
                row['saved'] is saved and row['eof'] is saved and row['temporary'] is False and
                row['bytes_verified'] == 4096*saved and row['ram_read'] == [[1408, 8]]*saved and
                (row['reads'], row['writes'], row['flushes'], row['unmount_flags']) == (304, 0, 0, 0) and
                row['store_events'] == [[1, 2, 0, 292], [2, 6, 0, 0], [3, 0, 0, 1]] and
                row['preload'] == [list(item) for item in RANGES[case]] and row['overlay_pages'] == (31 if saved else 17)
                and tuple(row[k] for k in ('largest_xid', 'selected_xid', 'best_at', 'desc', 'data_index')) == CHOICE[case]
                and row['selected_xid'] == row['superblock_xid'] == writers[case]['block0']['xid'],
                'unqualified mount or contents')
    a, b = (boots[case]['efi'] for case in CASES)
    require(a.keys() == b.keys() and [k for k in a if a[k] != b[k]] == ['EFI/UniXNU/Payloads/kernel.macho.adt'],
            'other differences between reader inputs')


def verify(ledger, *, replay):
    ro.reserve()
    ro.reader.private(ro.ROOT, ledger)
    require(ledger.name.startswith(ro.PREFIX) and type(replay) is bool and
            {p.name for p in ledger.iterdir()} == set(CASES) | ({'verified.json'} if replay else set()), 'wrong readers')
    boots = {}
    for case in CASES:
        d = ledger/case
        hashes = ro.writer.files(d, ro.FILES)
        saved = json.loads((d/'run.json').read_bytes())
        pid, output = saved.pop('qemu_pid'), saved.pop('output')
        with tempfile.TemporaryDirectory(dir=ro.ROOT) as tmp:
            rec, snap, token = ro.recipe(Path(tmp), case)
        require(type(pid) is int and pid > 0 and rec == saved and rec['input'] == output, 'cold inputs or output drift')
        boots[case] = inspect(d, case, rec, snap, token) | {'output': output, 'qemu_pid': pid, 'logs': hashes}
        require(ro.writer.files(d, ro.FILES) == hashes, 'changed reader ledger')
    content = json.dumps({'boots': boots, 'source': ro.PIN}, sort_keys=True, indent=2)+'\n'
    compare(json.loads(content)['boots'], json.loads((ro.SOURCE/'verified.json').read_bytes())['boots'])
    p = ledger/'verified.json'
    if replay:
        require(p.resolve() == p and p.stat().st_nlink == 1 and p.read_text() == content, 'cold evidence drift')
    else:
        with p.open('x') as fp:
            fp.write(content)
    print('verified:', sha(p), flush=True)
    return json.loads(content)


def run(replay):
    ledger = replay.resolve(strict=True) if replay else ro.collect()
    verify(ledger, replay=bool(replay))
