"""Independently verify the SystemOS test's guest transactions against IOStorage, CPU and NVMe checkpoints."""
import re
from collections import deque

import apfs
import app
import c2
import nvme
import pair
from pair import CHECK, FULL, HEADER, OPEN, TCG_READ, WINDOW, WINDOW_READ
from r0 import require
from system_fixture import BASE, CASES, MIB, PAGE, SECTORS, SIZE, SPAN, TABLE

START, MOUNT, READ, VERIFY, READY, STOP, EVENT, COMPLETE = ('_denali_system_'+name for name in
        ('start', 'mount', 'read', 'verify', 'ready', 'stop', 'event', 'complete'))
LOOKUP, FILE = '_vnode_lookup', '_vn_rdwr'
CLOSE, CLOSED = '_denali_tcg_close', '_denali_window_close'
LATE = ('__GLOBAL__sub_I_IOBlockStorageDevice.cpp', '__GLOBAL__sub_I_virt_system.cpp')
POINTS = (START, MOUNT, READ, VERIFY, READY, STOP, EVENT, COMPLETE, app.POLICY, app.SELECT, app.BIND, app.DIGEST, app.AUTH,
          app.DEVICE, app.CONFIG, app.REQUEST, app.CACHED, '_vfsinit', '_native_apfs_probe_checkpoint', HEADER, FULL, CHECK,
          '_mount', '_unmount', FILE, '_vfs_fsadd', TCG_READ, WINDOW_READ, OPEN, WINDOW, CLOSE, CLOSED, '_IOSetRecoveryBoot',
          LOOKUP, *LATE, '_boot_progress_poll')
ON = 'pci_nvme_mmio_start_success setting controller enable bit succeeded\n'
OFF = 'pci_nvme_mmio_stopped cleared controller enable bit\n'
IMAGE = BASE+MIB//PAGE
HASHES = IMAGE+SIZE//PAGE
POINT = '/private/preboot'
OLD = POINT+'/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e'
CACHE = POINT+'/System/Library/dyld/dyld_shared_cache_arm64e'
PLIST = POINT+'/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/Resources/Info.plist'


def table_pass():
    return [(HASHES+i, min(32, TABLE//PAGE-i)) for i in range(0, TABLE//PAGE, 32)]


def command_edges(text, symbols):
    """One C queue submission and one actual controller command per page, even on preemption of the wrapper."""
    def marker(name):
        return f' PC={symbols[name]:016x} '
    first, queue, runtime = map(marker, (TCG_READ, WINDOW_READ, '_OSRuntimeInitializeCPP'))
    pending = None
    switched = False
    edges = []
    attempts = reads = 0
    for item in re.split(r'(?=^ PC=|^pci_nvme_)', text, flags=re.MULTILINE):
        if item.startswith(first):
            # A TB observation is not a command. Account explicitly for the same full register state re-observed
            # after an async C++ registration, never remove this observation or allow intervening device activity.
            require(pending is None or (switched and pending == item), 'second wrapper state before page submission')
            pending, switched = item, False
            attempts += 1
        elif item.startswith(queue):
            require(pending is not None and not switched, 'queue entry without its caller')
            pending = None
            edges.append('window')
        elif pending is not None:
            require(item.startswith(runtime), 'activity before queue submission')
            switched = True
        elif item.startswith('pci_nvme_io_cmd '):
            edges.append('cmd')
        elif item.startswith('pci_nvme_read '):
            edges.append('read')
            reads += 1
    require(not pending and reads >= 10 and edges == ['cmd', 'read']*10+['window', 'cmd', 'read']*(reads-10),
            'unexpected GPT or per-page controller events')
    return attempts-(reads-10)


def controller(cpu, symbols, pages, *, triad=False):
    before, boundary, after = cpu.partition(' PC=')
    event, sectors = EVENT, SECTORS
    if triad:
        import triad_capture
        import triad_fixture
        event, sectors = triad_capture.EVENT, triad_fixture.SECTORS
        require(set(symbols) == triad_capture.REQUIRED, 'missing triad monitor')
    preamble, on, firmware = before.partition(ON)
    require(boundary and on and (triad or not preamble) and 'pci_nvme_' not in preamble and
            after.count(ON) == 1 and after.count(OFF) == 2 and after.count('pci_nvme_mmio_') == 3,
            'firmware and kernel controller lifetimes')
    pair.firmware(firmware, sectors=sectors)
    init, reset, rest = after.partition(OFF+ON)
    active, stopped, after_stop = rest.partition(OFF)
    def marker(n):
        return f' PC={symbols[n]:016x} '
    require(reset and stopped and 'pci_nvme_' not in init+after_stop and init.count(marker(WINDOW)) == 1 and
            init.rfind(' PC=') == init.index(marker(WINDOW)) and
            active.count(marker(CLOSE)) == active.count(marker(CLOSED)) == 1 and
            active.rfind(' PC=') == active.index(marker(CLOSED)) and 'pci_nvme_' not in active.partition(marker(CLOSE))[2] and
            after_stop.startswith(marker(event)), 'early or late controller activity')
    bus = nvme.check_bus(cpu, active, 10+len(pages), pages, system=not triad, triad=triad)
    repeated = command_edges(active, symbols)
    print('NVMe:', len(bus['read_lba_count']), 'kernel reads;', repeated, 'interrupted wrapper observations')
    return {'reads': len(bus['read_lba_count']), 'writes': bus['writes'], 'flushes': bus['flushes'], 'stopped': True,
            'firmware_reads': before.count('pci_nvme_read '), 'admin': bus['admin']}, repeated


def page_calls(rows, window):
    return queue_pages(rows, window, READ, SPAN, (app.REQUEST, CHECK, COMPLETE, STOP))


def queue_pages(rows, window, read, span, barriers):
    calls = deque()
    submitted = False
    pages = []
    for name, r in rows:
        if name == read:
            lun, pos, n, dst = r[:4]
            require(not calls and lun == 0 and dst and 0 < n <= 32 and BASE <= pos <= BASE+span//PAGE-n,
                    'overlapping or invalid transport read')
            calls.extend((pos-BASE+i, dst+i*PAGE) for i in range(n))
        elif name == TCG_READ:
            require(calls and r[:2] == calls[0], 'unexpected page or wrapper buffer')
            submitted = True  # command_edges separately verifies interrupted/re-observed calls
        elif name == WINDOW_READ:
            require(submitted and calls and r[:3] == (window, *calls.popleft()), 'wrong queue window, page or output buffer')
            submitted = False
            pages.append(r[1])
        elif name in barriers:
            require(not calls, 'unsubmitted pages')
    require(not calls, 'incomplete queue coverage')
    return pages


def requests(rows, device, crypto):
    """Reconstruct snapshots and table cache reads in order. No evictions are expected in this small file sample."""
    return cached_requests(rows, device, crypto, IMAGE, HASHES, SIZE, READ, COMPLETE)


def cached_requests(rows, device, crypto, image, hashes, length, read, complete):
    wanted, cache = deque(), set()
    checked = count = total = 0
    for name, r in rows:
        if name not in (app.REQUEST, read, CHECK, complete):
            continue
        if name == app.REQUEST:
            dev, buf, start, n, _, callback = r
            require(not wanted and dev == device and buf and callback and 0 <= start and 0 < n <= length//512-start,
                    'bad or overlapping window request')
            end = (start+n+7)//8
            for i in range(start//8, end, 32):
                wanted.append(('image', i, min(32, end-i)))
            wanted.append((complete, dev, n*512))
            count += 1
            total += n*512
            continue
        require(wanted, 'unrequested window transaction')
        kind, arg, size = wanted.popleft()
        if kind == 'image':
            require(name == read and r[:3] == (0, image+arg, size) and r[3], 'image extent mismatch')
            verify = []
            for i in range(size):
                page = (arg+i)//128
                if page not in cache:
                    require(len(cache) < 2048, 'unmodeled table eviction')
                    verify.append(('fill', hashes+page, 1))
                    cache.add(page)
                verify.append((CHECK, r[3]+i*PAGE, PAGE))
            wanted.extendleft(reversed(verify))
        elif kind == 'fill':
            require(name == read and r[:3] == (0, arg, size) and r[3], 'wrong cache fill')
        elif kind == CHECK:
            # VerifiedTableCache.h builds a one-entry view; its local index is always zero.
            require(name == CHECK and r[0] and r[1:5] == (0, arg, size, crypto), 'wrong window verification snapshot')
            checked += 1
        else:
            require(name == complete and r[:3] == (arg, 0, size), 'failed, early or short IOStorage completion')
    require(not wanted, 'incomplete window request')
    return count, total, checked, len(cache)


def transfers(rows, device, crypto, bad):
    initial, digest, traffic = [], [], []
    phase = queries = 0
    for name, r in rows:
        if name == EVENT:
            phase = r[0]
        if name == app.DIGEST:
            queries += 1
        if name not in (READ, CHECK, app.REQUEST, COMPLETE):
            continue
        if name == READ and phase in (16, 6):
            if phase == 6:
                require(queries == 2, 'only the first positive digest query may reread the table')
            (initial if phase == 16 else digest).append(r[1:3])
        else:
            require(not bad and phase in (3, 4, 7, 8, 9, 18, 10, 20, 11), 'data I/O outside published lifetime')
            traffic.append((name, r))
    full = table_pass()
    require(initial == [(BASE, 1), *full] and digest == ([] if bad else full), 'initial or envelope table pass')
    count, total, checked, fills = requests(traffic, device, crypto)
    require((count == total == checked == fills == 0) if bad else (total and checked > fills > 0), 'request coverage')
    return {'requests': count, 'bytes': total, 'verified_blocks': checked, 'cache_fills': fills, 'cache_hits': checked-fills,
            'initial_table_chunks': len(full), 'envelope_table_chunks': len(digest)}


def file_reads(rows):
    expected = []
    for plist, size, groups in ((0, 753664, 46), (1, 1777, 1)):
        expected.append((EVENT, (10, 0, size, plist)))
        for j in range(groups):
            index = 46 if plist else j
            width = PAGE if plist else 4*PAGE
            expected.extend(((FILE, (0, min(width, size), j*width, 2)), (VERIFY, (index, width)), (EVENT, (20, index, width, 1))))
        expected.append((EVENT, (11, 0, size, plist)))
    actual = []
    vnode = buf = None
    for name, r in rows:
        if name == EVENT and r[0] in (10, 11, 20):
            actual.append((name, r[:4]))
            if r[0] == 10:
                vnode = buf = None
        elif name == FILE:
            if not vnode:
                vnode, buf = r[1:3]
            require(vnode and buf and r[1:3] == (vnode, buf), 'changed vnode or file buffer')
            actual.append((name, (r[0], *r[3:6])))
        elif name == VERIFY:
            require(buf and r[1] == buf, 'verified a different buffer from vn_rdwr')
            actual.append((name, (r[0], r[2])))
    require(actual == expected, 'logical file offsets, lengths, hashes or read result')


def binding(rows, string, device, expected_uuid):
    phase = 0
    selected, queries, bound, calls, lookups = [], [], [], [], []
    for name, r in rows:
        if name == EVENT:
            phase = r[0]
        if name == app.SELECT:
            selected.append(r)
        if name == app.DIGEST:
            queries.append(r)
        if name == app.AUTH and r[0] == device:
            bound.append((phase, r[1], r[2]))
        if name in (app.SELECT, app.DIGEST, app.BIND, '_mount', '_unmount'):
            calls.append((name, phase))
        if name == LOOKUP and phase in (5, 8, 9, 18, 11):
            require(r[1] == 1 and r[2] and r[3], 'vnode lookup must not follow final symlink')
            lookups.append((phase, string(r[0])))
    require(calls == [(app.SELECT, 5), *((app.DIGEST, 6),)*3, ('_mount', 7), (app.BIND, 8), (app.DIGEST, 8), ('_unmount', 11)],
            'SystemOS selection and digest ordering')
    require(lookups == [(5, POINT), (8, POINT), (9, OLD), (18, CACHE), (11, PLIST)], 'unexpected path, legacy cache or sample')
    uuid, target, path, length = selected[0][:4]
    dev, foreign, digest = queries[0][:3]
    require(target and path and length == 64 and 0 < dev < 0xffffffff and digest and string(uuid) == expected_uuid and
            string(foreign) == apfs.FOREIGN != expected_uuid and all(r[:3] == (dev, uuid, digest) for r in queries[1:]) and
            [r[0] for n, r in rows if n == app.BIND] == [dev] and
            bound and bound[0][1] and bound == [(phase, bound[0][1], arg) for phase, arg in
            ((5, 0), (6, digest), (6, digest), (8, 0), (8, digest))], 'provider binding or UUID evidence')
    procs = [r[0] for n, r in rows if n in (MOUNT, '_mount', '_unmount')]
    require(len(procs) == 3 and procs[0] and len(set(procs)) == 1 and
            [r[1] for n, r in rows if n == MOUNT and r[1]], 'different init process or no scratch space')
    file_reads(rows)


def policy(rows, raw, base, anchor):
    config, = [r for n, r in rows if n == app.CONFIG]
    headers = [r for n, r in rows if n == HEADER]
    require(config[0] and config[2:4] == (IMAGE*PAGE, SIZE) and len(headers) == 4 and
            [r[:3] for n, r in rows if n == app.CACHED] == [(config[0], headers[1][0], TABLE)], 'SystemOS configuration')
    start, _, key, _, crypto, _ = headers[0]
    require(start % PAGE == 80 and crypto and key >= base and len(anchor) == 395 and raw.startswith(anchor, key-base) and
            headers[0][5] and len({h[5] for h in headers[:3]}) == 1 and
            [h[:5] for h in headers[:3]] == [(start+i*544, 544, key, 1, crypto) for i in range(3)], 'policy bundle or anchor')
    copy = headers[-1][0]
    require(copy and not copy % PAGE and copy != start-80 and headers[-1][1:] ==
            (544, copy+PAGE-395, 1, crypto, config[0]+0xf8), 'protected SystemOS policy view')
    return config[0], crypto


def verify(case, cpu, symbols, observed, raw, base, anchor, uuid):
    require(case in CASES, 'wrong SystemOS case')
    rows = pair.parse(cpu, symbols)
    def rec(name):
        return [r for n, r in rows if n == name]
    def string(addr):
        pos = addr-base
        require(0 <= pos < len(raw), 'expected a static path or UUID')
        return raw[pos:raw.index(b'\0', pos, pos+256)].decode('ascii')
    bad = case == 'bad-table'
    expected = ['_vfsinit', '_native_apfs_probe_checkpoint', START, app.POLICY, OPEN, WINDOW, *LATE, app.CONFIG, app.CACHED]
    if not bad:
        expected.append(app.DEVICE)
    expected += ['_IOKitBSDInit', '_IOFindBSDRoot', '_mdevadd', '_devfs_kernel_mount', '_load_init_program', MOUNT, READY]
    if not bad:
        expected += [app.SELECT, app.BIND, '_unmount']
    expected += [STOP, CLOSE, CLOSED, '_panic', '_panic_trap_to_debugger']
    require([n for n, _ in rows if n in expected] == expected and
            not {FULL, '_panic_with_options', '_IOSetRecoveryBoot'}.intersection(observed), 'SystemOS startup or stop order')
    require([n for n, _ in rows if n in (HEADER, app.POLICY, OPEN, app.CACHED)] ==
            [app.POLICY, HEADER, HEADER, HEADER, OPEN, app.CACHED, HEADER], 'header authentication order')
    gates = [1, 2, 16, 3, *([] if bad else [4]), 5, *([] if bad else [6, 7, 8, 9, 18, 10, 11, 10, 11, 12]), 17, 13, 14, 15]
    require([r[0] for n, r in rows if n == EVENT and r[0] != 20] == gates, 'SystemOS stage sequence')
    if not bad:
        require([r[0] if n == EVENT else n for n, r in rows if (n == EVENT and r[0] in (3, 4, 9, 10, 11, 12, 18)) or
                 n in (app.DEVICE, '_unmount')] == [3, app.DEVICE, 4, 9, 18, 10, 11, 10, 11, '_unmount', 12],
                'SystemOS files must be read on the live mount')
    events = [r[:4] for r in rec(EVENT)]
    print(case, 'events:', [r for r in events if r[0] != 20], 'file hashes:', sum(r[0] == 20 for r in events))
    device, crypto = policy(rows, raw, base, anchor)
    window = rec(WINDOW)[0][0]
    require(window and rec(CLOSED)[0][0] == window, 'wrong controller closed')
    pages = page_calls(rows, window)
    stats = transfers(rows, device, crypto, bad)
    bus, interrupted = controller(cpu, symbols, pages)
    main = [(1, 0, 0, 144), (2, 1, 3, c2.MD_SIZE), (16, 0, BASE, SPAN//PAGE), (3, int(not bad), 4 if bad else 0, 0 if bad else 2048)]
    if bad:
        main.append((5, 0, 1, 0))
        require(not {app.DEVICE, app.SELECT, app.BIND, app.AUTH, app.DIGEST, app.REQUEST, COMPLETE, CHECK,
                     '_mount', '_unmount', FILE, VERIFY}.intersection(observed), 'invalid policy published or consumed')
    else:
        require(rec(app.DEVICE)[0][0] == device and '_vfs_fsadd' in observed, 'wrong window or no filesystem')
        main += [(4, 1, 1, 1), (5, 1, 1, 0), (6, 1, 1, 1), (7, 1, 1, 1), (8, 0, 0, 0), (9, 1, 1, 1),
                 (18, 2, 0, 1), (12, 0, 0, 0)]
        binding(rows, string, device, uuid)
    main += [(17, 0, bus['reads'], 1), (13, stats['verified_blocks'], stats['verified_blocks'], 0),
             (14, stats['cache_hits'], stats['cache_fills'], 0), (15, stats['requests'], stats['bytes'], 0)]
    ending = [n if n != EVENT else r[0] for n, r in rows if n in (STOP, CLOSE, CLOSED, '_load_init_program_at_path') or
              (n == EVENT and r[0] in (5 if bad else 12, 17, 13, 14, 15))]
    require([r for r in events if bad or r[0] not in (10, 11, 20)] == main and
            ending == [5 if bad else 12, STOP, CLOSE, CLOSED, 17, 13, 14, 15]+['_load_init_program_at_path']*2 and
            [n for n, _ in rows[-4:]] == ['_load_init_program_at_path']*2+['_panic', '_panic_trap_to_debugger'],
            'SystemOS counters, quiescence or terminal state')
    return {'case': case, 'table_refused': bad, 'published': not bad, 'read_only_apfs': not bad,
            'clean_unmount': not bad, 'provider_binding': not bad, 'nvme': bus, 'traffic': stats,
            'files': [] if bad else [{'path': CACHE, 'bytes': 753664, 'hashes': 46}, {'path': PLIST, 'bytes': 1777, 'hashes': 1}],
            'legacy_lookup_errno': None if bad else 2}, interrupted
