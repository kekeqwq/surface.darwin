"""Reconstruct all guest reads, three ordered publications, root authorization, rollback and final quiescence."""
import app
import block
import c2
import guard
import pair
import system_trace as queue
from pair import (
    AUDIT,
    CHECK,
    CREATE,
    FREE,
    FULL,
    HEADER,
    IOCTL,
    LATE,
    LOAD,
    OPEN,
    PUBLISH,
    ROOT_SERVICE,
    SERVICE,
    SOURCE,
    WINDOW,
)
from r0 import require
from triad_capture import EVENT, LIMIT, READ, REQUIRED, STOP
from triad_fixture import BASE, CASES, LABELS, PAGE, SIZES, SPAN, STARTS, TABLES

IMAGES = tuple(BASE+i for i in STARTS[:3])
HASHES = tuple(BASE+i for i in STARTS[3:])
NEVER = (set(pair.NEVER)-{queue.CLOSE, queue.CLOSED}) | {FULL, LIMIT, app.DIGEST, app.SELECT, guard.RECOVERY, guard.STOP}
POLL = '_boot_progress_poll'
ORDER = (1, 2, 0)


def policy(rows, raw, base, anchor):
    configs = [r for n, r in rows if n == app.CONFIG]
    cached = [r for n, r in rows if n == app.CACHED]
    headers = [r for n, r in rows if n == HEADER]
    devices = [r[0] for r in configs]
    require(len(devices) == len(set(devices)) == len(cached) == 3 and all(devices) and len(headers) == 6,
            'three distinct providers, three header checks, three protected cache views')
    start, _, key, _, crypto, target = headers[0]
    require(start and start % PAGE == 80 and target and crypto and len(anchor) == 395 and key >= base and
            raw.startswith(anchor, key-base) and headers[:3] == [(start+i*544, 544, key, 1, crypto, target) for i in range(3)],
            'three ordered reference policies and original anchor')
    protected = {start-80}
    for i, device in enumerate(devices):
        copy = headers[i+3][0]
        require(configs[i][2:4] == (IMAGES[i]*PAGE, SIZES[i]) and cached[i][:3] == (device, start+i*544, TABLES[i]*PAGE) and
                copy and not copy % PAGE and copy not in protected and headers[i+3][1:] ==
                (544, copy+PAGE-395, 1, crypto, device+0xf8), 'selected header, window geometry or protected view')
        protected.add(copy)
    return devices, crypto


def preparation(rows, devices, bad):
    """A complete signature/table gate per window. No release or publication partway through a table."""
    gate = [(SOURCE,), (LOAD,), (app.POLICY,), (HEADER,), (HEADER,), (HEADER,), (LOAD,), *((n,) for n in LATE),
            (CREATE,), (SERVICE,), (ROOT_SERVICE,), (OPEN,), (WINDOW,), (1, 0, 1, 3), (READ, BASE, 1), (2, 3, 1, 2)]
    for i, device in enumerate(devices):
        gate.extend([(app.CONFIG,), (app.CACHED,), (HEADER,)])
        gate.extend((READ, HASHES[i]+offset, min(32, TABLES[i]-offset)) for offset in range(0, TABLES[i], 32))
        if not bad or i < 2:
            gate.append((3, i, device, i+1))
    if bad:
        for i in (2, 1, 0):
            gate.extend([(4, i, devices[i], int(i < 2)), (FREE, devices[i])])
        gate.append((5, 1, 2, 4))  # Prepare window 2 (App), VR_HASH_TABLE, no scheduled publisher.
    else:
        gate.append((PUBLISH,))
    watched = {item[0] for item in gate} | {PUBLISH, FREE, app.DEVICE, app.REQUEST, CHECK, AUDIT, STOP}
    actual, scratch = [], set()
    for idx, (name, r) in enumerate(rows):
        if name == EVENT:
            actual.append(r[:4])
        elif name == READ:
            require(r[0] == 0 and r[3], 'wrong LUN or no policy scratch')
            scratch.add(r[3])
            actual.append((name, *r[1:3]))
        elif name == FREE:
            actual.append((name, r[0]))
        elif name in watched:
            actual.append((name,))
        if len(actual) == len(gate):
            require(actual == gate and len(scratch) == 1, 'policy-table ranges, preparation, rollback or schedule')
            return idx+1
    raise ValueError('incomplete triad preparation')


def transfers(rows, devices, crypto, bad):
    """Demultiplex actual, non-overlapping requests. A shared cache entry is keyed by window and relative page."""
    started, ready, traffic = [], [], {d: [] for d in devices}
    current = None
    copied = 0
    published = False
    progress = []
    for name, r in rows:
        if name == app.DEVICE:
            require(not bad and len(started) < 3 and started == ready and r[0] == devices[ORDER[len(started)]],
                    'SystemOS and App must be ready before the next start')
            started.append(r[0])
        elif name == app.REQUEST:
            require(current is None and r[0] in started, 'request before publication or overlapping requests')
            current = r[0]
            traffic[current].append((name, r))
        elif name in (READ, CHECK, POLL):
            require(current, 'traffic outside IOStorage request')
            if name == READ and r[1] < HASHES[0]:
                copied += 1
            if name in (CHECK, POLL):
                progress.append(name)
            if name != POLL:
                traffic[current].append((name, r))
        elif name == EVENT:
            if r[0] == 9:
                require(current and current == r[1] and (not progress or progress[-1] == POLL), 'mismatched completion')
                traffic[current].append((EVENT, r[1:4]))
                current = None
            elif r[0] == 6:
                require(len(started) == len(ready)+1 and r[:4] == (6, ORDER[len(ready)], started[-1], 1) and traffic[started[-1]],
                        'media not ready, wrong ancestor or no APFS I/O')
                ready.append(started[-1])
            elif r[0] == 7:
                require(not published and len(ready) == 3 and r[:4] == (7, 0, 3, 3), 'publication result')
                published = True
            else:
                require(r[0] in (8, 13, 14, 15, 16, 17), 'unexpected triad event or integrity failure')
        elif name in (STOP, AUDIT, '_vfs_mountroot'):
            require(not current and (bad or len(started) == 3), 'premature root or stop')
    require(current is None and (not started if bad else len(started) == 3 and len(ready) >= 2), 'incomplete publication or read')
    stats = {}
    for i, dev in enumerate(devices):
        count, total, verified, fills = queue.cached_requests(traffic[dev], dev, crypto, IMAGES[i], HASHES[i], SIZES[i], READ, EVENT)
        require((count == total == verified == fills == 0) if bad else (count and total and verified > fills > 0),
                'unused or prematurely accessed volume')
        stats[LABELS[i]] = {'requests': count, 'bytes': total, 'verified_blocks': verified, 'cache_fills': fills,
                            'cache_hits': verified-fills}
    blocks = sum(s['verified_blocks'] for s in stats.values())
    require(progress == [CHECK, POLL]*blocks and sum(s['cache_fills'] for s in stats.values()) <= 2048,
            'verifier success or shared cache limit')
    return stats, copied, len(ready), published


def root(rows, devices, bad):
    """The kernel's own ioctl result and its independent signed-window audit must both be observed."""
    gates = ('_IOKitBSDInit', '_IOFindBSDRoot', '_vfs_mountroot', '_VFS_ROOT', '_IOSecureBSDRoot', IOCTL, app.BIND, app.AUTH, AUDIT)
    path = [(n, r) for n, r in rows if n in gates or n == EVENT and r[0] == 8]
    if bad:
        require(not path, 'root operation after bad table')
        return None
    calls = [r for n, r in path if n == IOCTL and r[1] == 0x80046833]
    chain = [r for n, r in path if n == app.AUTH]
    require(len(calls) == 1 and calls[0][0] and calls[0][2:4] == (0, 0) and 0 < len(chain) <= 64,
            'missing FSIOC_KERNEL_ROOTAUTH or verified ancestry')
    prefix = [n for n, r in path if n != IOCTL or r[1] == 0x80046833]
    require(prefix == [*gates[:5], '_VFS_ROOT', IOCTL, app.BIND, *([app.AUTH]*len(chain)), AUDIT, EVENT] and
            [r for n, r in path if n == IOCTL][-1] == calls[0], 'root selector, vnode, ioctl or audit order')
    providers = [r[0] for r in chain]
    device = next(r[0] for n, r in path if n == app.BIND)
    require(0 < device < 0xffffffff and all(providers) and len(set(providers)) == len(chain) and
            [d for d in providers if d in devices] == [devices[0]] and providers[-1] == devices[0] and
            chain[0][1] and all(r[1:3] == (chain[0][1], 0) for r in chain), 'root not bound to verified OS')
    error, authorized, mounted = path[-2][1][:3]
    require(device == mounted and path[-1][1][:4] == (8, device, device, 3), 'selected vs mounted dev_t or not read-only APFS')
    require((error, authorized) == (80, 1), f'unexpected filesystem or block-provider decision: {error}, {authorized}')
    return error


def terminal(rows, case, bus, stats, copies, string):
    def total(key):
        return sum(item[key] for item in stats.values())
    counts = [(17, 0, bus['reads'], 1), (13, total('verified_blocks'), copies, 0), (14, total('cache_hits'), total('cache_fills'), 0),
              (15, total('requests'), total('bytes'), 0), (16, 2048, 0, 0)]
    require([r[:4] for n, r in rows if n == EVENT and r[0] >= 13] == counts and
            bus['reads'] == 11+sum(TABLES)+total('verified_blocks')+total('cache_fills'), 'counter or quiescence mismatch')
    last = [STOP, queue.CLOSE, queue.CLOSED, *([EVENT]*5), '_panic', '_panic_trap_to_debugger', guard.SPIN]
    require(len(rows) > len(last) and [n for n, _ in rows[-len(last):]] == last and rows[-len(last)-1][0] == EVENT and
            rows[-len(last)-1][1][0] == (5 if case == 'bad-table' else 8) and
            [string(r[0]) for n, r in rows if n == '_panic'] == [pair.PANICS[case]], 'wrong refusal or terminal sequence')


def verify(case, log, trace, symbols, staged, raw, anchor):
    require(case in CASES and set(symbols) == REQUIRED, 'unmonitored triad')
    external = guard.Monitor.external(trace)
    cpu = block.unique_entries(trace)
    guard.Monitor.returns(cpu, symbols)
    rows = pair.parse(cpu, symbols)
    observed = c2.verify(log, cpu, staged, symbols)
    base = int(staged['base'], 16)
    bad = case == 'bad-table'
    def string(address):
        pos = address-base
        require(0 <= pos < len(raw), 'non-static triad kernel string')
        return raw[pos:raw.index(b'\0', pos, pos+256)].decode('ascii')
    def rec(name):
        return [r for n, r in rows if n == name]
    boot = c2.boot_steps()[:-2]+['_vfsinit', SOURCE, LOAD, app.POLICY, HEADER, *LATE, CREATE, SERVICE, ROOT_SERVICE, OPEN,
                                 WINDOW, EVENT, READ, pair.TCG_READ, pair.WINDOW_READ, app.CONFIG, app.CACHED]
    if not bad:
        boot += [PUBLISH, app.DEVICE, app.REQUEST, CHECK, POLL]
    boot += [STOP, queue.CLOSE, queue.CLOSED, '_panic', '_panic_trap_to_debugger', guard.SPIN]
    require([n for n in observed if n in boot] == boot and not NEVER.intersection(observed) and
            [string(r[0]) for r in rec(LOAD)] == ['com.apple.iokit.IOStorageFamily', 'com.apple.filesystems.apfs'] and
            all(len(rec(n)) == 1 for n in ('_vfsinit', SOURCE, app.POLICY, *LATE, CREATE, SERVICE, ROOT_SERVICE, OPEN, WINDOW,
                STOP, queue.CLOSE, queue.CLOSED, '_panic', '_panic_trap_to_debugger', guard.SPIN)) and
            len(rec(PUBLISH)) == int(not bad) and (bad or '_vfs_fsadd' in observed), 'BSD, storage, monitor or boot order')
    devices, crypto = policy(rows, raw, base, anchor)
    require([r[0] for r in rec(FREE)] == (devices[::-1] if bad else []) and
            rec(SERVICE)[0][:2] == rec(ROOT_SERVICE)[0][:2] and all(rec(SERVICE)[0][:2]) and
            all(r[1] == rec(SERVICE)[0][0] for r in rec(app.DEVICE)), 'publisher owner or cleanup')
    first = preparation(rows, devices, bad)
    require(not any(n in (HEADER, app.CACHED, app.CONFIG, FREE, CREATE) for n, _ in rows[first:]) and
            not any(n in (POLL, '_IOKitBSDInit', '_IOFindBSDRoot', '_vfs_mountroot', '_VFS_ROOT', IOCTL, app.BIND, app.AUTH)
                    for n, _ in rows[:first-1]), 'late preparation or premature data/volume operation')
    stats, copies, ready, complete = transfers(rows[first:], devices, crypto, bad)
    error = root(rows, devices, bad)
    if not bad:
        print('FSIOC_KERNEL_ROOTAUTH errno:', error, 'verified provider:', rec(AUDIT)[0][1], 'chain depth:', len(rec(app.AUTH)))
        require([n for n, _ in rows[-14:-11]] == [app.AUTH, AUDIT, EVENT], 'late traffic between device audit and stop')
    window = rec(WINDOW)[0][0]
    require(window and rec(queue.CLOSED)[0][0] == window, 'wrong queue closed')
    pages = queue.queue_pages(rows, window, READ, SPAN, (app.REQUEST, CHECK, EVENT, STOP, app.CONFIG, app.CACHED, FREE))
    bus, interrupted = queue.controller(cpu, symbols, pages, triad=True)
    terminal(rows, case, bus, stats, copies, string)
    recovery = guard.Monitor.check(case, True, rows, raw, base)
    recovery.update(external)
    print(case, 'windows', stats, 'observed ready:', ready, 'publisher complete:', complete)
    return {'case': case, 'panic': pair.PANICS[case], 'nvme': bus, 'recovery': recovery, 'traffic': stats,
            'published': [] if bad else [LABELS[i] for i in ORDER], 'discarded': list(reversed(LABELS)) if bad else [],
            'table_error': 'VR_HASH_TABLE' if bad else None, 'read_only_apfs_root': not bad,
            'device_and_verified_provider_match': not bad, 'fs_ioc_kernel_rootauth_errno': error, 'accepted': False}, {
                'interrupted_wrapper_observations': interrupted, 'ready': ready, 'publisher_complete': complete}
