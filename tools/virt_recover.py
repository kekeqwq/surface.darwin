"""Fresh read-only Darwin guests for pinned interrupted store snapshots.

Never boot saved argv or use a live disk. The only backing object is a private
DataMedium clone. No write fence, reset/format, ticket issue, or physical I/O.
"""
import json
import os
import re
import shutil
import tempfile
from pathlib import Path

import apfs
import virt_barrier as barrier
from r0 import require, sha
from sources import ROOT
from virt_ticket import block, c2, commit, data, guest, store

REF = ROOT/'evidence/darwin-barrier-tcg.json'
PIN = '5713e5e4d28728a18b9daa646bce13e00a499da71fdea2d6629bf00256bba214'
CASES = barrier.CASES
FAULTS = ('fault-full', 'fault-global')
FAULT_REF = ROOT/'evidence/darwin-checkpoint-io-tcg.json'
FAULT_PIN = '7ae7366cd89db44f44cadff1d0c9c9522fc7273a2e41a9d44b9029979dc10c1e'
READER = ROOT/'build/darwin-recover-nlq53kpk'
READER_REF = ROOT/'evidence/darwin-recover-ro-tcg.json'
READER_PIN = '75b2958eae1169ade008da73f4f3e69f21077f61f6ad4079695af001ab822fd1'
FAILED_PAGES = (1, 23, 24, 25, 26, 137, 151, 152, 165, 176, 177, 178, 179, 180, 181, 182, 183)
TX = ['df', 'get', 'df', 'job', 'ticks']


def controller(src):
    """Keep GPT, full digest and header checks. No reachable NVMe write, Flush or arming call."""
    require(src.count('sp11_nvme_arm_write_fence(') == src.count('bool acceptWrite(') == 1, 'store template drift')
    src = src[:src.index('    if (sp11_nvme_arm_write_fence(')]+'''    if (phase != 2 || ctrl.allow_write || ctrl.fence_armed) return 16;
    qualified = true;
    return 0;
}
}

'''+src[src.index('extern "C" unsigned denali_commit_begin('):]
    src = apfs.substitute(src, '(phase != 1 && phase != 2)', 'phase != 2')
    src = apfs.substitute(src, 'qualified && !failed ? 2 : 0', 'qualified && !failed ? 1 : 0')
    src = src[:src.index('extern "C" int native_ufs_store_write(')]+'''extern "C" int native_ufs_store_write(uint64_t, uint32_t, const void *) {
    panic("TCG read-only: unexpected write");
}
extern "C" int native_ufs_store_write_cached(uint64_t, uint32_t, const void *) {
    panic("TCG read-only: unexpected cached write");
}
extern "C" int native_ufs_store_sync(void) {
    panic("TCG read-only: unexpected sync");
}
'''+src[src.index('extern "C" void denali_commit_stop('):]
    src = apfs.substitute(src, 'failed || sp11_nvme_flush(&ctrl)',
                          'failed || ctrl.allow_write || ctrl.fence_armed || ctrl.writes || ctrl.flushes')
    require(not any(word in src for word in ('sp11_nvme_write(', 'sp11_nvme_flush(', 'sp11_nvme_arm_write_fence(')),
            'mutating operation in read-only guest')
    return src


def mount_source(src):
    for old, new in (('if (phase != 1 && phase != 2) return;', 'if (phase != 2) return;'),
                     ('expected_store = update ? 3 : 2;', 'expected_store = 6;'),
                     ('.flags = 0, .data = scratch', '.flags = MNT_RDONLY, .data = scratch'),
                     ('if (same && apfs && writable) {', 'if (same && apfs && !writable) {'),
                     ('if (same && apfs && writable && !error && marker_verified)',
                      'if (same && apfs && !writable && !error && marker_verified && !native_ram_block_writes)')):
        src = apfs.substitute(src, old, new)
    return src


def source(case):
    require(case in CASES and sha(REF) == PIN, 'only archived interrupted fixtures')
    run = json.loads(REF.read_text())['runs'][0]
    src = ROOT/run['ledger']
    require(src.resolve() == src and sha(src/'verified.json') == run['verified_sha256'], 'unknown source ledger')
    row = run['results']['boots'][case]
    d = src/case
    for k in ('run.json', 'snapshot.zlib'):
        require((d/k).resolve() == d/k and sha(d/k) == row['logs'][k], 'snapshot or command provenance')
    snap = store.read_snapshot(d/'snapshot.zlib')
    token = json.loads((d/'run.json').read_text())['serial_tx'][1].split()[1]
    require(apfs.hash_bytes(snap) == row['output'] and store.file_page(token, snap) == 176, 'not the pinned snapshot')
    return snap, token


def snapshot(work, case):
    if case not in FAULTS:
        return source(case)
    import virt_checkpoint_io as fault
    require(work == READER and sha(FAULT_REF) == FAULT_PIN and sha(READER_REF) == READER_PIN and sha(REF) == PIN,
            'only the fixed checkpoint failure and prior reader')
    doc = json.loads(FAULT_REF.read_bytes())
    src = ROOT/doc['ledger']
    require(src.resolve() == src and src.parent == fault.WORK and sha(src/'verified.json') == doc['verified_sha256'] and
            json.loads((src/'verified.json').read_bytes()) == doc['results'] and doc['baseline'] == PIN, 'fault provenance')
    fault.compare(doc['results']['boots'])
    name = case.removeprefix('fault-')
    row = doc['results']['boots'][name]
    d = src/name
    require(all((d/k).resolve() == d/k and sha(d/k) == row['logs'][k] for k in ('run.json', 'snapshot.zlib')),
            'other fault snapshot')
    snap = store.read_snapshot(d/'snapshot.zlib')
    token = json.loads((d/'run.json').read_text())['serial_tx'][1].split()[1]
    require(apfs.hash_bytes(snap) == row['output'] and store.file_page(token, snap) == 176, 'unqualified fault bytes')
    return snap, token


def recipe(work, d, case):
    for name, pin in PINS.items():
        p = work/'virt-commit'/name
        require(p.resolve() == p and sha(p) == pin, 'reader input changed: '+name)
    snap, token = snapshot(work, case)
    inputs = store.stage(d, work, 'reopen', snap, recover=True)
    cmd = store.command_template(d, inputs)
    cmd.extend(['-icount', 'shift=3,align=off,sleep=on'])
    cmd[cmd.index(store.DRIVE)] += ',readonly=on'
    efi = guest.hashes(d)
    if case in FAULTS:
        ref = json.loads(READER_REF.read_bytes())['results']['boots']['full']['efi']
        adt = 'EFI/UniXNU/Payloads/kernel.macho.adt'
        require(adt in efi and efi | {adt: ref[adt]} == ref and not any('blkdebug' in arg for arg in cmd),
                'not the exact existing reader or injection left enabled')
    require(all(token.encode() not in (d/'synthetic'/p).read_bytes() for p in efi) and
            token.encode() not in commit.inputs(work) and 'data-reset' not in inputs[0]['args'] and
            'tcgcommit=2' in inputs[0]['args'], 'reset or file supplied outside storage')
    return {'inputs': list(inputs), 'argv': cmd, 'efi': efi, 'serial_tx': TX, 'input': apfs.hash_bytes(snap)}


def capture(work, ledger, case):
    private(work, ledger)
    require(case in (FAULTS if ledger.name.startswith('ledger-fault-') else CASES), 'not a reader arm')
    d = ledger/case
    d.mkdir(mode=0o700)
    rec = recipe(work, d, case)
    snap, _ = snapshot(work, case)
    with c2.DataMedium(snap) as medium:
        cmd = rec['argv'].copy()
        slot = store.DRIVE+',readonly=on'
        require(cmd.count(slot) == 1 and cmd[cmd.index(slot)-1] == '-drive' and medium.snapshot() == snap,
                'not the read-only clone')
        cmd[cmd.index(slot)] = slot.format(private=medium.checked_path())
        pid = guest.exchange(d, cmd, iter(TX), readback=True)
        require(medium.snapshot() == snap and guest.hashes(d) == rec['efi'], 'changed synthetic input')
        with (d/'run.json').open('x') as fp:
            json.dump(rec | {'qemu_pid': pid, 'output': apfs.hash_bytes(medium.snapshot())}, fp, indent=2)
    print(case, 'host stopped', pid, flush=True)


def private(work, ledger):
    require(os.geteuid() and shutil.disk_usage(ROOT).free > 12 << 30 and work.parent == ROOT/'build' and
            work.name.startswith('darwin-recover-') and ledger.parent == work and ledger.name.startswith('ledger-') and
            all(p.resolve() == p and p.stat().st_uid == os.geteuid() and p.stat().st_mode & 0o777 == 0o700
                for p in (work, ledger)), 'not a private reader')


PINS = {'virt_commit.cpp': '317ec83c5060c811d60f4a0a5271039b79b0553c0bb3c611c8af7ad2bf0dad47',
        'apfs_mount.c': 'b1b88651fd24ae1ed2fc744946f94e7ad71576df8280eb196fbac4fb6020d48a',
        'commit_bus.inc': 'fc63592edd7e333502aaea9465d4071262de62046d87fff2b01c0aef598c9b37',
        'commit_fixture.h': 'dcfb53a4d34eb8efea28e6189514bbe4eaa16904a90009f600fbedeaa662d501'}


def ranges(case):
    require(case in CASES+FAULTS, 'unknown reader')
    head = [(0, 1), (1, 1)]
    if case in FAULTS or case in barrier.META:
        return head+[(3, 1 if case in FAULTS else 2), (25, 4), (139, 1), (153, 2), (167, 1), (178, 8)]
    return head+[(167, 1), (178, 1)]


def bus(case, early, body, mounted):
    prefix = commit.prefix_ops()
    reads = [(2, commit.FIRST+p*8, count*8) for p, count in ranges(case)]
    ops = prefix+prefix[:2]+reads+prefix[:2]
    require('pci_nvme_' not in mounted and not any(k in early for k in ('pci_nvme_write', 'pci_nvme_flush')) and
            all(' opc 0x2 ' in line for line in early.splitlines() if 'pci_nvme_io_cmd' in line) and
            [line for line in body.splitlines() if 'pci_nvme_' in line] == list(data.bus_lines(ops)),
            'not the exact read-only preload or late I/O')
    return len(ops)


def selection(log, case):
    require(case in CASES+FAULTS, 'unknown arm')
    found = case in barrier.META
    messages = [line for line in log.splitlines() if 'disk1 ' in line and
                ('checkpoint search:' in line or 'stable checkpoint indices:' in line or 'reloading after' in line)]
    if found:
        expected = ['nx_mount:1506: disk1 checkpoint search: largest xid 5, best xid 5 @ 1',
                    'nx_mount:1508: disk1 reloading after unclean unmount, checkpoint xid 5, superblock xid 4',
                    'nx_mount:1533: disk1 stable checkpoint indices: desc 0 data 14']
    else:
        largest = 5 if case in FAULTS else 4
        expected = [f'nx_mount:1506: disk1 checkpoint search: largest xid {largest}, best xid 4 @ 7',
                    'nx_mount:1533: disk1 stable checkpoint indices: desc 6 data 10']
    require(messages == expected, 'unexpected APFS checkpoint selection')
    return int(re.search(r'best xid (\d+)', messages[0])[1])


def console(log, case):
    require(case in CASES+FAULTS, 'unknown lookup')
    root = 'df\n/  hfs  root_device  ro\n/System/Volumes/Data  '
    text = 'saved 4096 bytes and EOF' if case in barrier.META else 'neither name exists'
    head, first, get, second, job, ticks, end = log.split(guest.trace.PROMPT)
    require(head.endswith(guest.trace.READY+'\n') and first == root+'apfs  /dev/disk1s1  ro\n' and
            get.startswith('get\nread-only: '+text+'\n') and get.count('unmounting volume TCGData') == 1 and
            get.endswith('scratch unmounted; md0 visible\n') and second == root+'hfs  root_device  ro\n' and
            job == 'job\nchild exited 23; boot ID verified\n' and not end and 'panic(cpu' not in log,
            'not a read-only file lookup followed by detach and a working child')
    m = re.fullmatch(r'ticks\ncompleted sleeps: ([1-9][0-9]*)\n', ticks)
    require(m, 'timer did not advance')
    return int(m[1])


def inspect(work, d, case, rec):
    snap, token = snapshot(work, case)
    require(guest.hashes(d) == rec['efi'] and rec['input'] == apfs.hash_bytes(snap), 'changed boot files or disk')
    image, bits = barrier.catalog.view(commit.inputs(work), snap)
    found = case in barrier.META
    require(barrier.catalog.current(image) == barrier.BASE, 'wrong block zero object graph')
    if case in FAULTS:
        ck = barrier.catalog.ck
        require(bits == sum(1 << i for i in FAILED_PAGES) and ck.header(image[4096:8192]) == (1, 5, ck.CPM, 0) and
                ck.header(image[8192:12288]) == (1, 1, ck.NXSB, 0) and
                image[8192:12288] == commit.inputs(work)[8192:12288], 'not the failed descriptor pair')
    else:
        require(bits.bit_count() == 2+16*found and (not found or barrier.catalog.next_pair(image) == barrier.PAIR),
                'not the verified descriptor pair')
    report, s, pcs = rec['inputs']
    log = (d/'serial.log').read_bytes().decode('ascii', 'replace').replace('\r', '')
    cpu = block.unique_entries((d/'cpu.log').read_text())
    observed = guest.trace.verify_startup(log, cpu, report, s, guest.INIT, True)
    denied = (commit.FENCE, '_sp11_nvme_write', '_sp11_nvme_flush', '_native_ufs_store_write',
              '_native_ufs_store_write_cached', '_native_ufs_store_sync', '_sp11_nvme_probe_ecam', data.DIRECT,
              '_fsync', '_rename', '_unlink', '_panic', '_load_dylinker')
    require(not set(denied).intersection(observed) and token not in log and 'virtio_blk_handle_write' not in cpu,
            'write, panic, loader or unexpected serial input')
    xid = selection(log, case)
    ticks = console(log, case)
    def pc(k):
        return f' PC={s[k]:016x} '
    early, tail = cpu.split(pc(commit.BEGIN))
    body, mounted = tail.split(pc('_mount'))
    count = bus(case, early, body, mounted)
    expected = [(1, 2, 0, 292), (2, 6, 0, 0), (3, 0, 0, 1)]
    require(data.records(cpu, s, commit.EVENT) == expected and
            [v[:2] for v in data.records(body, s, '_native_ufs_store_read')] == ranges(case) and
            body.split(pc(commit.EVENT))[0].count('pci_nvme_read ') == 292 and
            data.records(cpu, s, apfs.EVENT) == [(1, 0, 0, 0), (2, 144, 144, 1), (3, c2.MD_SIZE, commit.SIZE, 1),
            (4, 1, 1, 1), (10, 1, 1, 0), (5, 1, 1, 0), (6, 0, 0, 1), (7, 1, 1, 0), (8, 0, 0, 0),
            (9, 0, 0, 6), (11, 0, 0, 0), (12, 0, 0, 0)], 'not a clean read-only mount, preload and stop')
    parts = cpu.split(pc(apfs.EVENT))
    apfs.marker_io(parts[8], parts[9], s, False)
    rows = guest.trace.user_rows(cpu, pcs)
    store.receipts(rows, 'reopen' if found else 'empty', token, (work/'md0/root/boot.id').read_bytes(), ticks)
    def edge(code):
        return f' PC={pcs["init_receipt"]:016x} X00={code:016x} '
    user = mounted.split(edge(0x60))[1]
    window, tail = user.split(edge(0x61 if found else 0x64))
    names = {v: k for k, v in (s | pcs).items()}
    calls = [names.get(int(x[:16], 16)) for x in window.split(' PC=')[1:]]
    require(calls == ['_open', '_open']+(['_read', data.REQUEST, '_read', '_sys_close'] if found else ['_getpid'])
            and [r[2:] for r in data.records(window, s, data.REQUEST)] == [(1408, 8)]*found,
            'wrong file lookup or RAM page read')
    detach, late = tail.split(edge(0x62))
    path = ['_unmount', '_mac_mount_check_umount', '_safedounmount', '_dounmount', '_VFS_UNMOUNT',
            apfs.EVENT, commit.STOP, commit.EVENT, commit.EVENT, '_statfs64']
    actual = [names.get(int(x[:16], 16)) for x in detach.split(' PC=')[1:]]
    args = [data.records(detach, s, name)[0][:2] for name in path[2:5]]
    require([k for k in actual if k in path] == path and len(set(args)) == 1 and args[0][0] and not args[0][1] and
            not data.records(late, s, data.REQUEST) and pc('_wait4') in late and pc('_execve') in late and
            edge(0x40) in late, 'unsafe or incomplete detach or no post-stop liveness')
    detail = {}
    if case in FAULTS:
        require(log.count('mount-complete volume TCGData, requested by: init (pid 1)') == 1 and
                'pci_nvme_err_' not in cpu and 'I/O error' not in log, 'missing read-only mount or new errors')
        detail = {'largest_xid': 5, 'best_at': 7, 'preload': ranges(case), 'overlay_pages': bits.bit_count(),
                  'reads_before_controller': early.count('pci_nvme_read '), 'residual_data_page': 176}
    return detail | {'selected_xid': xid, 'superblock_xid': 4, 'read_only': True, 'saved': found, 'temporary': False,
            'bytes_verified': 4096*found, 'eof': found, 'ram_read': [[1408, 8]]*found, 'el0': len(rows),
            'reads': count, 'writes': 0, 'flushes': 0, 'store_events': expected, 'unmount_flags': 0,
            'ticks': ticks, 'input': rec['input'], 'efi': rec['efi']}


def verify(work, ledger, *, replay, fault=False):
    private(work, ledger)
    require(type(fault) is bool and ledger.name.startswith('ledger-fault-') == fault and
            (not fault or work == READER), 'wrong recovery profile')
    cases = FAULTS if fault else CASES
    arms = {}
    for case in cases:
        d = ledger/case
        paths = ('run.json', 'cpu.log', 'serial.log')
        require(d.resolve() == d and d.stat().st_uid == os.getuid() and d.stat().st_mode & 0o777 == 0o700 and
                all((d/k).resolve() == d/k and (d/k).is_file() and (d/k).stat().st_nlink == 1 and
                    (d/k).stat().st_uid == os.getuid() for k in paths), 'reader files not independent')
        saved = json.loads((d/'run.json').read_text())
        pid, output = saved.pop('qemu_pid'), saved.pop('output')
        with tempfile.TemporaryDirectory(dir=work) as tmp:
            rec = recipe(work, Path(tmp), case)
        require(type(pid) is int and pid > 0 and saved == rec and output == rec['input'], 'reader inputs or media drift')
        arms[case] = inspect(work, d, case, rec) | {'output': output, 'qemu_pid': pid, 'logs': {k: sha(d/k) for k in paths}}
    reference = arms['fault-full' if fault else 'full']
    require(len({r['qemu_pid'] for r in arms.values()}) == len(cases) and
            all({k: v for k, v in row['efi'].items() if not k.endswith('.adt')} ==
                {k: v for k, v in reference['efi'].items() if not k.endswith('.adt')} for row in arms.values()),
            'not independent readers of the same build')
    content = json.dumps({'boots': arms, 'source': FAULT_PIN if fault else PIN}, sort_keys=True, indent=2)+'\n'
    p = ledger/'verified.json'
    if replay:
        require(not p.is_symlink() and p.read_text() == content, 'reader evidence changed')
    else:
        with p.open('x') as fp:
            fp.write(content)
    print('verified:', sha(p))


def run_fault(replay):
    if replay:
        verify(READER, replay.absolute(), replay=True, fault=True)
        return
    ledger = Path(tempfile.mkdtemp(prefix='ledger-fault-', dir=READER))
    print('ledger:', ledger, flush=True)
    for case in FAULTS:
        capture(READER, ledger, case)
    verify(READER, ledger, replay=False, fault=True)


def run(workspace, replay):
    if replay:
        d = replay.resolve(strict=True)
        verify(d.parent, d, replay=True)
        return
    work = Path(tempfile.mkdtemp(prefix='darwin-recover-', dir=ROOT/'build'))
    d = Path(tempfile.mkdtemp(prefix='ledger-', dir=work))
    print('ledger:', d, flush=True)
    private(work, d)
    store.build(workspace.resolve(strict=True)/'out', work, recover=True)
    for case in CASES:
        capture(work, d, case)
    verify(work, d, replay=False)
