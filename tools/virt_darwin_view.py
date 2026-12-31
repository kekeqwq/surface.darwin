"""Exercise the real XNU union lookup with two inert, synthetic, read-only volumes, never OS binaries."""
import json
import os
import re
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

import apfs
import block
import c2
import data
import virt_darwin as guest
import virt_darwin_bind as bind
from denali_smp_xcall_tcg import checked_run
from r0 import require, sha
from sources import ROOT

PROFILE = apfs.PROFILE
CASES = ('base', 'cover', 'merge', 'root')
LIBS, PATHS = bind.LIBS, bind.BASE_PATHS
# R and D are separate locations on md0. U is the single APFS upper.
TREE = {'R': ('root', (0, 1, 2, 4)), 'D': ('root/view', (0, 1, 2, 4)), 'U': ('upper', (0, 1, 2, 3))}
EXPECTED = {'base': 'RRR-R- DDD-D-', 'cover': 'RRR-R- UUUU--', 'merge': 'RRR-R- UUUUD-', 'root': 'UUUUR- DDD-D-'}
REQUESTS = ['ticks', 'view', 'job', 'view', 'ticks']
LOOKUP = bind.LOOKUP
SYMBOLS = (*guest.SYMBOLS, LOOKUP, '_native_union_identity', '_native_union_visflags', '_mount_common',
           '_mac_mount_check_mount', '_VFS_MOUNT', '_sys_close', '_unmount', '_rename')


def locations(binding):
    if binding:
        return bind.LOCATIONS
    return {(label, i): prefix+'/'+PATHS[i] for label, (prefix, indices) in TREE.items() for i in indices}


def tokens(work, *, binding=False):
    lower = (work/PROFILE/'md0.hfs').read_bytes()
    upper = apfs.unpack((work/PROFILE/'seed.bin').read_bytes())
    values = {}
    for (label, index), relative in locations(binding).items():
        path = work/'md0'/relative
        require(path.is_file() and not path.is_symlink() and path.stat().st_mode & 0o777 == 0o444,
                'unexpected lookup sentinel mode')
        raw = path.read_bytes()
        wanted = (0, 1) if label == 'U' else (1, 0)
        require(len(raw) == 16 and raw[0] == ord(label) and (lower.count(raw), upper.count(raw)) == wanted,
                'expected unique layer sentinel in exactly one image')
        values[label, index] = raw
    require(len(set(values.values())) == (16 if binding else 12), 'duplicate view sentinel')
    return values


def fixture(work, dest, *, binding=False):
    layout = ROOT/'evidence/boot-layout.json'
    require(sha(layout) == 'a7d332b5488600bcdc13853c93901f2e3762363996be4217daad54b3b18fd524' and
            tuple(json.loads(layout.read_text())['layout']['collisions']['different_system_libraries']) == LIBS,
            'historical library collision list changed')
    tmp = work/'md0'
    root = tmp/'root'
    for role, (_, _, target) in guest.program_pins(False, view=True, binding=binding).items():
        path = root/target.lstrip('/')
        path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(work/(role+'.macho'), path)
        path.chmod(0o755)
    (root/'boot.id').write_bytes(os.urandom(16))
    for (label, _), relative in locations(binding).items():
        path = tmp/relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(label.encode()+os.urandom(15))
        path.chmod(0o444)
    if binding:
        alias = root/bind.ALIAS.lstrip('/')
        alias.parent.mkdir(parents=True)
        alias.symlink_to(bind.TARGET)
    lower = c2.fixture(tmp, 'hfs')
    subprocess.run(['/usr/bin/hdiutil', 'create', '-fs', 'APFS', '-volname', 'TCGData', '-srcfolder', 'upper',
                    '-size', '32m', '-layout', 'NONE', '-format', 'UDTO', 'upper.cdr'], cwd=tmp, check=True, timeout=60)
    upper = (tmp/'upper.cdr').read_bytes()
    metadata = {**apfs.superblocks(upper), **apfs.loader().pack(tmp/'upper.cdr', dest/'seed.bin'),
                'root_sha256': apfs.hash_bytes(lower)}
    (dest/'md0.hfs').write_bytes(lower)
    (dest/'fixture.json').write_text(json.dumps(metadata, indent=2)+'\n')
    require(apfs.unpack((dest/'seed.bin').read_bytes()) == upper, 'APFS packing')
    (dest/'apfs_fixture.h').write_text(apfs.header(dest))
    tokens(work, binding=binding)


def build(out, work, *, binding=False):
    units = guest.apfs_inputs(out)
    tree, src, dest = out/'tree', out/PROFILE, work/PROFILE
    require(sha(src/'kern_exec.o.argv.json') == '8eec58e641cc2d47f051729237be10053b58bcf0524e9a8fbc6aa75bb9d9651e' and
            sha(src/'kern_exec.c') == '80978acaa7ae233c4e1419dab27a8cd439b63288c84490e2c1dbf32624f45556',
            'different scratch exec input')
    guest.programs(work, view=True, binding=binding)
    dest.mkdir()
    (work/'tree').symlink_to(tree, target_is_directory=True)
    fixture(work, dest, binding=binding)
    for name in ('start_data_disk.inc', 'bsd_init.o', 'apfs_nostore.o', 'kern_exec.c'):
        shutil.copyfile(src/name, dest/name)
    # Reuse the diskless selector unchanged. Replace its RW marker and firmlink
    # checks with a separate RO test. No changes to any VFS implementation.
    original = (ROOT/'probe/apfs_mount.c').read_text()
    pre = original[:original.index('static int\ndenali_marker(')]
    body = original[original.index('__attribute__((noinline,used)) void\ndenali_apfs_mount('):]
    body = body[:body.index('    vfs_context_t ctx = vfs_context_current();')]
    body = apfs.substitute(body, '    bool update = true;\n', '')
    if binding:
        pre += bind.boot_helper(src, tree)
    (dest/'apfs_mount.c').write_text(pre+body+'#include "virt_view_mount.inc"\n}\n')
    recipe = (src/'kern_exec.o.argv.json').read_text().replace('/private/tmp/denali-xsn4s0os/out/', str(out)+'/')
    cmd = json.loads(recipe.replace(str(src), str(dest)))
    require(cmd[2:5] == [str(dest/'kern_exec.c'), '-o', str(dest/'kern_exec.o')] and
            '-DDENALI_TCG_APFS=1' in cmd and '-DDENALI_TCG_COMMIT=1' not in cmd, 'not volatile APFS')
    checked_run(cmd, tree/guest.virt_console.OBJ/'bsd/DEVELOPMENT', dest/'exec.log', 90)
    guest.link_variant(out, work, PROFILE, 'libDenaliVirtApfs.a', [*units, dest/'virt_apfs.o', dest/'apfs_nostore.o'])


def stage(tmp, work, case, *, binding=False):
    cases = bind.CASES if binding else CASES
    require(case in cases, 'unknown lookup test')
    pcs = guest.check_programs(work, view=True, binding=binding)
    report = c2.stage(tmp, work, True, apfs_case='match', virt_init=True)
    guest.attach_console(tmp, report, view=cases.index(case)+1, binding=binding)
    symbols = c2.addresses(work/PROFILE/'mach.development.bcm2837', report['text_delta'],
                           SYMBOLS+bind.EXTRA if binding else SYMBOLS)
    cmd = guest.command(tmp, report, symbols, pcs, False, trace=True)
    # Host-clock interrupts can land between a pre-TB CPU dump and the
    # instruction itself. Use instruction-count time in this test only;
    # never discard repeated samples across a timer interrupt.
    cmd.extend(['-icount', 'shift=3,align=off,sleep=on'])
    require(cmd.count('-drive') == 3 and cmd[cmd.index('-nic')+1] == 'none' and cmd[cmd.index('-monitor')+1] == 'none',
            'diskless guests only')
    return {'inputs': [report, symbols, pcs], 'argv': list(map(str, cmd)), 'serial_tx': REQUESTS}


def dialogue(log, case, *, binding=False):
    prefix, *parts = log.split(guest.trace.PROMPT)
    require(len(parts) == 6 and not parts[-1] and prefix.endswith(guest.trace.READY+'\n') and
            log.count(guest.trace.BANNER) == 1 and 'Darwin 25.5.0  arm64   PID 1 running' in prefix and
            'CPUs: 1   page bytes: 4096   memory MiB: 512' in prefix and 'panic(cpu' not in log, 'PID 1 console')
    if binding:
        reply = 'root preboot alias outer: '+bind.EXPECTED[case]
    else:
        reply = '/ + /view: '+EXPECTED[case]
    require(parts[1] == parts[3] == 'view\n'+reply+'\n' and
            parts[2] == 'job\nchild exited 23; boot ID verified\n', 'lookup results or second child')
    ticks = []
    for answer in (parts[0], parts[4]):
        m = re.fullmatch(r'ticks\ncompleted sleeps: ([1-9]\d*)\n', answer)
        require(m, 'timer response')
        ticks.append(int(m[1]))
    require(ticks[1] >= ticks[0]+4, 'timer stalled')
    return ticks


def mount_events(case):
    events = [(1, 0, 0, 0), (2, 144, 144, 1), (3, c2.MD_SIZE, apfs.SIZE, 1), (4, 1, 1, 1),
              (10, 1, 1, 0), (5, 1, 1, 0), (20, CASES.index(case)+1, 0, 0)]
    if case != 'base':
        flags = 1 if case == 'cover' else 33
        root = int(case == 'root')
        events += [(21, 0, 0, flags), (22, 1, 1, root), (23, flags, 1 if root else flags, 1-root), (24, 1, 0, 0)]
    return events


def check_mount(cpu, s, case, *, binding=False):
    mounted = case != 'base'
    events = mount_events('root')+bind.mount_events(case) if binding else mount_events(case)
    require(data.records(cpu, s, apfs.EVENT) == events, 'unexpected APFS or union identity')
    sequence = [apfs.MOUNT, apfs.EVENT, apfs.EVENT, apfs.SEED, data.ATTACH, apfs.MODE, apfs.EVENT, apfs.EVENT]
    mount = ['_mount', '_mount_common', '_mac_mount_check_mount', '_VFS_MOUNT']
    forbidden = {'_mount', '_VFS_MOUNT', '_vnode_setasfirmlink', *apfs.GUARD}
    if mounted:
        sequence += mount+[apfs.EVENT]*4
    count = 2+mounted
    if binding:
        n = bind.CASES.index(case)
        count += n
        sequence += [apfs.EVENT]+(mount+['_bindfs_mount', '_bindfs_getbackingvnode', apfs.EVENT])*n+[apfs.EVENT]
        forbidden.update(('_bindfs_mount', '_bindfs_getbackingvnode'))
    sequence += ['_load_init_program_at_path']
    watch = {s[k]: k for k in set(sequence) | forbidden}
    _, tail = cpu.split(f' PC={s["_load_init_program"]:016x} ')
    require([watch[p] for x in re.findall('^ PC=([0-9a-f]+)', tail, re.MULTILINE) if (p := int(x, 16)) in watch]
            == sequence, 'read-only mount phase')

    drive, = data.records(cpu, s, apfs.RAM)
    requests = data.records(cpu, s, data.REQUEST)
    require(drive[0] and [r[0] for r in data.records(cpu, s, data.ATTACH)] == [drive[0]] and requests and
            all(v[0] == drive[0] and 0 < v[3] <= apfs.SIZE//512-v[2] for v in requests), 'RamBlock mismatch')
    mounts = [r[0] for r in data.records(cpu, s, '_VFS_MOUNT')]
    require(len(mounts) == len(set(mounts)) == count and all(mounts), 'missing or reused mount identity')
    if binding:
        bind.check_mounts(cpu, s, mounts)
    return mounts


def file_op(cpu, s, mounts, case, i, source):
    # External statfs can disguise the origin of a lower file. Capture the
    # real input to native_union_identity as well as the reported mount.
    missing, upper = source == '-', source == 'U'
    below = case == 'root' and not upper or case == 'merge' and i >= 6 and not upper
    fallback = [LOOKUP] if below else []
    steps = ['_open', *fallback]
    if not missing:
        steps += ['_read', '_read', '_sys_close', '_statfs64', *fallback, '_native_union_visflags']
    watch = {s[name]: name for name in ('_open', '_read', '_sys_close', '_statfs64', LOOKUP,
                                         '_native_union_visflags', '_write', '_fsync', '_unlink', '_rename')}
    calls = [watch[p] for x in re.findall('^ PC=([0-9a-f]+)', cpu, re.MULTILINE) if (p := int(x, 16)) in watch]
    require(calls == steps, f'file {i} syscall or lookup sequence: {calls}')
    if not missing:
        tail = cpu.split(f' PC={s["_statfs64"]:016x} ')[1]
        origin, = data.records(tail, s, '_native_union_identity')
        visible, = data.records(tail, s, '_native_union_visflags')
        require(origin[0] == mounts[2 if upper else 0] and visible[0] == mounts[2 if upper or case == 'root' else 0],
                'reported volume substituted for actual source')
    return calls.count(LOOKUP)


def receipts(rows, case, values, boot_id, ticks):
    base = guest.trace.bootstrap_receipts(boot_id, 1)
    labels = EXPECTED[case].replace(' ', '')
    fsids = {}
    active, beats = [], 0
    for name, r in rows:
        if name == 'init_receipt' and r[0] == 0x40:
            beats += 1
            require(len(active) in (9, 33, 37, 61) and
                    r == (64, beats, 1, *struct.unpack('<QQ', boot_id), 0, 0, 0), 'invalid timer receipt')
        else:
            active.append((name, r))
    require(beats >= ticks[1] and len(active) == 61 and active[:9]+active[33:37] == base,
            'expected startup, two children and 24 lookups')
    for start in (9, 37):
        for i, label in enumerate(labels):
            begin, (name, row) = active[start+2*i:start+2*i+2]
            require(begin == ('init_receipt', (0x70, i, 1, 0, 0, 0, 0, 0)) and name == 'init_receipt',
                    'lookup boundary')
            if label == '-':
                require(row == (0x71, i, 2, 0, 0, 0, 0, 0), 'missing ENOENT')
            else:
                ident = 2 if label == 'U' or case == 'root' else 1
                flags = 33 if ident == 2 and case != 'cover' else 1
                fsid = fsids.setdefault(ident, row[5])
                require(fsid and row == (0x71, i, 0, *struct.unpack('<QQ', values[label, i % 6]), fsid, ident, flags),
                        f'unexpected content or reported filesystem for path {i}')
    require(len(set(fsids.values())) == len(fsids), 'APFS and md0 must be distinct when separately visible')
    return {'apfs' if k == 2 else 'hfs': v for k, v in fsids.items()}


def call_path(cpu, s, pcs, mounts, case):
    starts = cpu.split(f' PC={pcs["init_receipt"]:016x} X00=0000000000000070 ')[1:]
    require(len(starts) == 24, 'lookup count')
    counts = []
    for i, (part, source) in enumerate(zip(starts, EXPECTED[case].replace(' ', '')*2, strict=True)):
        window, _ = part.split(f' PC={pcs["init_receipt"]:016x} X00=0000000000000071 ')
        counts.append(file_op(window, s, mounts, case, i % 12, source))
    require(counts[:12] == counts[12:], 'lookup changed on the second pass')
    return {'fallbacks_per_path': counts[:12], **check_exec(cpu, s, pcs, case)}


def check_exec(cpu, s, pcs, case):
    activate = f' PC={s["_exec_activate_image"]:016x} '
    exec_fallbacks = [len(data.records(t.split(f' PC={s["_exec_mach_imgact"]:016x} ')[0], s, LOOKUP))
                      for t in cpu.split(activate)[1:]]
    require(exec_fallbacks == [int(case == 'root')]*3, 'wrong exec fallback for init and two jobs')
    wanted = [*guest.trace.LOAD, 'init_start']+['_pipe', '_fork', '_execve', *guest.trace.LOAD, 'job_start',
                                               'job_receipt', '_exit']*2
    watch = {(s | pcs)[key]: key for key in set(wanted)}
    require([watch[p] for x in re.findall('^ PC=([0-9a-f]+)', cpu, re.MULTILINE) if (p := int(x, 16)) in watch]
            == wanted and len(data.records(cpu, s, '_wait4')) == 2, 'unexpected exec order')
    user = cpu.split(f' PC={pcs["init_start"]:016x} ')[1]
    transfers = len(data.records(user, s, data.REQUEST))
    require(bool(transfers) == (case != 'base') and len(data.records(user, s, '_cnread')) >= len(REQUESTS) and
            not any(data.records(user, s, k) for k in ('_unmount', '_unlink', '_fsync', '_rename')),
            'unexpected user side effects or missing media/serial traffic')
    return {'fallbacks_during_exec': exec_fallbacks,
            'total_traversals': len(data.records(cpu, s, LOOKUP)), 'user_ramblock_requests': transfers}


def verify(work, d, case, record, *, binding=False):
    r, s, pcs = record['inputs']
    cpu = block.unique_entries((d/'cpu.log').read_text())
    log = (d/'serial.log').read_bytes().decode('ascii', 'replace').replace('\r', '')
    observed = guest.trace.verify_startup(log, cpu, r, s, guest.INIT, case != 'base')
    require(not set(observed).intersection(('_panic', '_panic_with_options', '_panic_trap_to_debugger',
                                            '_load_dylinker', '_cs_invalid_page')), 'panic or dyld in static test')
    ticks = dialogue(log, case, binding=binding)
    rows = guest.trace.user_rows(cpu, pcs)
    values = tokens(work, binding=binding)
    boot_id = (work/'md0/root/boot.id').read_bytes()
    mounts = check_mount(cpu, s, case, binding=binding)
    if binding:
        ids = bind.receipts(rows, case, values, boot_id, ticks)
        paths = {**check_exec(cpu, s, pcs, 'root'), **bind.call_path(cpu, s, pcs, mounts, case)}
        layers = bind.EXPECTED[case]
    else:
        ids = receipts(rows, case, values, boot_id, ticks)
        paths = call_path(cpu, s, pcs, mounts, case)
        layers = EXPECTED[case]
    adt = (d/guest.PAYLOAD/'kernel.macho.adt').read_bytes()
    require(apfs.hash_bytes(guest.normalized_adt(adt)) == r['adt_normalized_sha256'], 'ADT drift')
    return {**paths, 'reported_fsids': ids, 'layers': layers, 'el0': len(rows), 'ticks': ticks,
            'mount_events': data.records(cpu, s, apfs.EVENT), 'guest': guest.hashes(d), 'adt': apfs.hash_bytes(adt),
            'seed': apfs.hash_bytes(guest.decode(adt)['/chosen']['random-seed']),
            'logs': {n: sha(d/n) for n in ('run.json', 'cpu.log', 'serial.log')}}


def compare(results, *, binding=False):
    cases = bind.CASES if binding else CASES
    require(set(results) == set(cases) and all(len({v[key] for v in results.values()}) == len(cases)
            for key in ('seed', 'qemu_pid')), 'need four independently staged guests')
    files = [results[k]['guest'] for k in cases]
    menu = 'EFI/UniXNU/unixnu.toml'
    require(all(set(f) == set(files[0]) for f in files) and len({f[menu] for f in files}) == len(cases) and
            all(len({f[k] for f in files}) == 1 for k in files[0] if k != menu), 'only lookup mode may differ')


def exercise(work, *, replay=None, binding=False):
    run = replay or Path(tempfile.mkdtemp(prefix='ledger-', dir=work))
    print('ledger:', run, flush=True)
    results = {}
    for case in (bind.CASES if binding else CASES):
        d = run/case
        if not replay:
            d.mkdir()
            record = stage(d, work, case, binding=binding)
            pid = guest.exchange(d, record['argv'], iter(REQUESTS))
            (d/'run.json').write_text(json.dumps(record | {'qemu_pid': pid}, indent=2)+'\n')
        else:
            with tempfile.TemporaryDirectory(dir=work) as tmp:
                record = stage(Path(tmp), work, case, binding=binding)
                saved = json.loads((d/'run.json').read_text())
                pid = saved.pop('qemu_pid')
                require(saved == record and guest.hashes(Path(tmp)) == guest.hashes(d), 'guest input drift')
        require(type(pid) is int and pid > 0, 'missing QEMU process')
        results[case] = verify(work, d, case, record, binding=binding) | {'qemu_pid': pid}
        print(case, results[case]['layers'], results[case]['fallbacks_per_path'], flush=True)
    compare(results, binding=binding)
    content = json.dumps(results, indent=2, sort_keys=True)+'\n'
    if replay:
        require((run/'verified.json').read_text() == content, 'view evidence drift')
    else:
        with (run/'verified.json').open('x') as f:
            f.write(content)
    print('verified:', sha(run/'verified.json'))


def run(workspace, ledger, *, binding=False):
    prefix = 'darwin-bind-' if binding else 'darwin-view-'
    if workspace:
        work = Path(tempfile.mkdtemp(prefix=prefix, dir=ROOT/'build'))
        print(work, flush=True)
        build(workspace.resolve(strict=True)/'out', work, binding=binding)
        exercise(work, binding=binding)
    else:
        ledger = ledger.resolve(strict=True)
        work = ledger.parent
        require(ledger.name.startswith('ledger-') and work.parent == ROOT/'build' and work.name.startswith(prefix)
                and work.stat().st_uid == os.geteuid() and work.stat().st_mode & 0o777 == 0o700, 'not a view ledger')
        exercise(work, replay=ledger, binding=binding)
