"""Fixed, diskless macOS-style Preboot lookup experiment. Never stages real cryptex content."""
import re
import struct

import data
import virt_darwin as guest
from r0 import require, sha

CASES = ('bare', 'outer', 'system', 'both')
ALIAS = '/System/Cryptexes/OS'
PREBOOT = '/System/Volumes/Preboot'
POINT = PREBOOT+'/Cryptexes/OS'
TARGET = '../..'+POINT
SOURCE = '/private/var/ngpu/preboot'
JSC = 'System/Library/Frameworks/JavaScriptCore.framework/Versions/A/Resources/Info.plist'
LIBS = ('libsystem_kernel.dylib', 'libsystem_platform.dylib', 'libsystem_pthread.dylib')
BASE_PATHS = (*('usr/lib/system/'+name for name in LIBS), 'System/Library/dyld/dyld_shared_cache_arm64e',
         'usr/lib/system/denali-lower', 'usr/lib/system/denali-absent')
LOOKUP = '_lookup_traverse_union'
GROUP = (*BASE_PATHS, JSC)
PATHS = (*(prefix+'/'+name for prefix in ('', POINT, ALIAS) for name in GROUP),
         PREBOOT+'/denali-covered', PREBOOT+'/denali-source')
LOCATIONS = {('R', i): 'root/'+GROUP[i] for i in (0, 1, 2, 4)}
LOCATIONS.update({('U', i): 'upper/'+GROUP[i] for i in (0, 1, 2, 3, 6)})
LOCATIONS.update({('D', i): 'root'+SOURCE+'/Cryptexes/OS/'+GROUP[i] for i in (0, 1, 2, 3, 4)})
LOCATIONS['R', 21] = 'root'+PATHS[21]
LOCATIONS['D', 22] = 'root'+SOURCE+'/denali-source'
EXPECTED = {'bare': 'UUUUR-U ------- ------- R-', 'outer': 'UUUUR-U DDDDD-- DDDDD-- RD',
            'system': 'UUUUR-U DDDUD-U DDDUD-U RD', 'both': 'UUUUR-U UUUU--U UUUU--U RD'}
EXTRA = ('_bindfs_mount', '_bindfs_getbackingvnode', '_bind_lookup', '_bindfs_read', '_bindfs_open', '_bindfs_close',
         '_readlink', '_VNOP_READLINK', '_mac_vnode_check_readlink')


def boot_helper(src, tree):
    # Use only the existing, boot-time read-only mount helper, never the owner
    # installer, GPU, Data, recovery, or authentication paths. No VFS patches.
    ops = tree/'.cache/xnu-work/bsd/miscfs/bindfs'
    require(sha(src/'kern_exec.c') == '80978acaa7ae233c4e1419dab27a8cd439b63288c84490e2c1dbf32624f45556' and
            sha(ops/'bind_vfsops.c') == '786e00cd317d710d682fd9fca2897f1d9b7eccd12f465f8ea9f365af54641685' and
            sha(ops/'bind_vnops.c') == 'ee86b9097df2c7389048d398fb904eb59155f5b2f18a224cca03d6612c3e8390',
            'unexpected boot or bindfs sources')
    text = (src/'kern_exec.c').read_text()
    helper = text[text.index('static int\nnative_cryptex_os_bind('):text.index('static void\nnative_cryptex_os_view(')]
    caller = text[text.index('static void\nnative_owner_macos_cryptex_view('):]
    calls = re.findall(r'error = native_cryptex_os_bind\(p, scratch, "([^"]+)", "([^"]+)", (\w+)\);', caller[:caller.index('\n}')])
    require(calls == [(SOURCE, PREBOOT, 'MNT_UNION'), ('/System', POINT+'/System', '0'), ('/usr', POINT+'/usr', '0')]
            and JSC in caller[:caller.index('\n}')], 'unexpected macOS bind sequence')
    return ('#define DENALI_TCG_BIND 1\nextern volatile int native_bindfs_boot_mount;\n'+helper+
            '#include "virt_preboot.inc"\n')

def mount_events(case):
    n = CASES.index(case)
    return [(25, n+1, 0, 0), *((26+i, 0, 1, 1 if i else 33) for i in range(n)), (29, 0, 0, 0)]


def check_mounts(cpu, s, mounts):
    binds = data.records(cpu, s, '_bindfs_mount')
    roots = [r[0] for r in data.records(cpu, s, '_bindfs_getbackingvnode')]
    require([r[0] for r in binds] == mounts[3:] and all(not r[1] for r in binds) and
            len(binds) == len(roots) == len(set(roots)) and all(roots), 'missing bindfs roots or backing vnodes')


def identity(case, i):
    """Actual statfs input and visible mount, indexed by VFS_MOUNT order (not fsid)."""
    if i < 7 or i == 21:
        return (2, 2) if i in (0, 1, 2, 3, 6) else (0, 2)
    if i == 22 or case == 'outer':
        return 3, 3
    if i % 7 in (3, 6):
        return 4, 4
    return (5, 5) if case == 'both' else (3, 3)


def receipts(rows, case, values, boot_id, ticks):
    base = guest.trace.bootstrap_receipts(boot_id, 1)
    labels = EXPECTED[case].replace(' ', '')
    active, beats, fsids = [], 0, {}
    for name, row in rows:
        if name == 'init_receipt' and row[0] == 0x40:
            beats += 1
            require(len(active) in (9, 57, 61, 109) and
                    row == (0x40, beats, 1, *struct.unpack('<QQ', boot_id), 0, 0, 0), 'unexpected timer evidence')
        else:
            active.append((name, row))
    require(len(active) == 109 and beats >= ticks[1] and active[:9]+active[57:61] == base, 'init and child receipts')
    for start in (9, 61):
        require(active[start:start+2] == [('init_receipt', (0x72, 1, 0, 0, 0, 0, 0, 0)),
                                          ('init_receipt', (0x73, 1, len(TARGET), 0, 0, 0, 0, 0))],
                'relative symlink target not checked')
        for i, tag in enumerate(labels):
            offset = start+2+2*i
            begin, (name, result) = active[offset:offset+2]
            require(begin == ('init_receipt', (0x70, i, 1, 0, 0, 0, 0, 0)) and name == 'init_receipt',
                    'wrong Preboot lookup boundary')
            if tag == '-':
                require(result == (0x71, i, 2, 0, 0, 0, 0, 0), 'expected ENOENT')
                continue
            _, visible = identity(case, i)
            value = values[tag, i % 7 if i < 21 else i]
            fsid = fsids.setdefault(visible, result[5])
            expected = (0x71, i, 0, *struct.unpack('<QQ', value), fsid, 2 if visible == 2 else 3,
                        33 if visible in (2, 3) else 1)
            require(fsid and result == expected, f'wrong content, volume or flags at {i}')
    require(set(fsids) == set(range(2, 3+CASES.index(case))) and len(set(fsids.values())) == len(fsids),
            'visible mount aliases')
    return {('apfs', 'outer', 'System', 'usr')[m-2]: value for m, value in fsids.items()}


# A missing lookup inside a plain inner bind must stop there. In contrast,
# a miss directly in the outer union consults the covered md0 directory.
LINK = ('_mac_vnode_check_readlink', '_VNOP_READLINK')
WATCH = ('_open', '_read', '_sys_close', '_statfs64', '_native_union_visflags', LOOKUP, '_write', '_unlink', '_rename',
         '_fsync', '_bindfs_open', '_bindfs_read', '_bindfs_close', '_readlink', *LINK)


def calls(cpu, s):
    watch = {s[k]: k for k in WATCH}
    return [watch[p] for x in re.findall(r'^ PC=([0-9a-f]+)', cpu, re.MULTILINE) if (p := int(x, 16)) in watch]


def file_op(cpu, s, mounts, case, i):
    tag = EXPECTED[case].replace(' ', '')[i]
    path = [LOOKUP, *LINK] if 14 <= i < 21 else []
    if i >= 7 or tag != 'U':
        path.append(LOOKUP)
    real, visible = identity(case, i)
    if case != 'bare' and (i == 21 or (tag == '-' and visible == 3)):
        path.append(LOOKUP)
    bound = tag != '-' and real >= 3
    steps = ['_open', *path]
    if tag != '-':
        if bound:
            steps += ['_bindfs_open', '_read', '_bindfs_read', '_read', '_bindfs_read', '_sys_close', '_bindfs_close']
        else:
            steps += ['_read', '_read', '_sys_close']
        steps += ['_statfs64', *path, '_native_union_visflags']
    require(calls(cpu, s) == steps, f'wrong {case} syscall, alias, union or bind path: {i}')
    if tag != '-':
        tail = cpu.split(f' PC={s["_statfs64"]:016x} ')[1]
        origin, = data.records(tail, s, '_native_union_identity')
        reported, = data.records(tail, s, '_native_union_visflags')
        require((origin[0], reported[0]) == (mounts[real], mounts[visible]), 'bindfs or union identity mismatch')
    # The positive name cache may suppress VNOP_LOOKUP, never require a
    # repeated hit to rewalk the same bindfs directories.
    misses = len(data.records(cpu, s, '_bind_lookup'))
    if i < 7 or case == 'bare':
        require(not misses, 'unexpected bindfs traversal')
    elif i == 21 or tag == '-':
        require(misses, 'no bindfs miss for covered or absent name')
    return steps.count(LOOKUP), steps.count('_VNOP_READLINK'), steps.count('_bindfs_read'), misses


def call_path(cpu, s, pcs, mounts, case):
    def edge(step):
        return f' PC={pcs["init_receipt"]:016x} X00={step:016x} '

    reads = cpu.split(edge(0x72))[1:]
    require(len(reads) == 2, 'missing alias target checks')
    for part in reads:
        check, _ = part.split(edge(0x73))
        require(calls(check, s) == ['_readlink', LOOKUP, *LINK], 'missing md0 alias readlink')
    starts = cpu.split(edge(0x70))[1:]
    require(len(starts) == 46, 'expected two passes of 23 paths')
    samples = []
    for i, part in enumerate(starts):
        window, _ = part.split(edge(0x71))
        samples.append(file_op(window, s, mounts, case, i % 23))
    fallback, symlink, bound, lookups = (list(v) for v in zip(*samples, strict=True))
    require(all(counts[:23] == counts[23:] for counts in (fallback, symlink, bound)), 'pass mismatch')
    user = cpu.split(f' PC={pcs["init_start"]:016x} ')[1]
    links = data.records(user, s, '_VNOP_READLINK')
    checks = data.records(user, s, '_mac_vnode_check_readlink')
    require(len(links) == 2+sum(symlink) and len({row[0] for row in links}) == 1 and links[0][0] and
            [(r[0], r[2]) for r in links] == [(r[1], r[0]) for r in checks] and
            len(data.records(user, s, '_readlink')) == 2, 'different alias, missing MAC or unexpected readlink')
    require(len(data.records(user, s, '_bindfs_read')) == sum(bound) and
            len(data.records(user, s, '_bindfs_open')) == len(data.records(user, s, '_bindfs_close')) == sum(bound)//2,
            'unaccounted bindfs file operation')
    return {'fallbacks_per_path': fallback[:23], 'followed_links_per_path': symlink[:23],
            'bind_reads_per_path': bound[:23], 'bind_lookup_counts': [sum(lookups[:23]), sum(lookups[23:])],
            'same_link_vnode_reads': len(links)}
