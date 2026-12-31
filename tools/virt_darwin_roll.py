"""One TCG VM, three warm restarts with a host-refreshed synthetic input.

Not independent reboot: the host verifies the stopped overlay and restages
only the private ADT and create→reopen menu before sending a serial command.
Never refresh a claim from an unverified medium. No device or image CLI.
"""
import itertools
import json
import os
import tempfile
import tomllib
import zlib
from pathlib import Path

import apfs
import block
import c2
import commit
import data
import virt_darwin as guest
import virt_darwin_power as power
import virt_darwin_store as store
from r0 import require, sha
from sources import ROOT

ADT = 'EFI/UniXNU/Payloads/kernel.macho.adt'
MENU = 'EFI/UniXNU/unixnu.toml'
MODES = (b'tcgcommit=1 data-reset=1', b'tcgcommit=2')
CYCLE_SHA = '52d7a8aded6a552a23c3f43b9d1c97e748cee16050d0ad0c9d27b7e9fac34490'


def reference():
    path = ROOT/'evidence/darwin-cycle-tcg.json'
    require(sha(path) == CYCLE_SHA, 'different cycle evidence')
    return json.loads(path.read_text())


def read_inputs(base):
    files = guest.hashes(base)
    fat = base/'synthetic'
    return {k: v for k, v in files.items() if k not in (ADT, MENU)}, (fat/ADT).read_bytes(), (fat/MENU).read_bytes()


def claim(blob):
    normalized = guest.normalized_adt(blob)
    chosen = guest.decode(blob)['/chosen']
    key = chosen['denali-store-sha256']
    require(len(key) == 32 and normalized.count(key) == 1, 'ambiguous claim')
    return key, chosen['random-seed'], normalized.replace(key, bytes(32))


def menu_after_create(initial):
    require(initial.count(MODES[0]) == 1 and MODES[1] not in initial, 'missing create-only boot arguments')
    # Keep the layout of QEMU's transient, guest-read-only FAT constant.
    return initial.replace(*MODES)+b'\n'*(len(MODES[0])-len(MODES[1]))


def check_transition(first, nxt, before):
    immutable, old, menu = first
    fixed, adt, next_menu = nxt
    require(type(before) is bytes and len(before) == commit.SECTORS*512, 'not the complete synthetic medium')
    require(fixed == immutable and next_menu == menu_after_create(menu), 'change outside the TCG boot mode')
    key, seed, rest = claim(adt)
    initial, prev, reviewed = claim(old)
    require(len(adt) == len(old) and seed != prev and key != initial and rest == reviewed and
            key == data.digest(before[commit.START:commit.END]), 'unexpected ADT transition')


def prepare(d, work, case, before):
    require(case in power.ROLL, 'unknown boot')
    inputs = store.stage(d, work, 'create' if case == 'create' else 'reopen', before, cycle=True)
    profile, _, _ = inputs
    cmd = store.command_template(d, inputs)
    require(cmd.count('-no-reboot') == 1 and cmd.count('if=none,id=esp,format=raw,readonly=on,file=fat:synthetic') == 1,
            'not the isolated synthetic FAT')
    cmd.remove('-no-reboot')
    # Same instruction-clock convention as the lookup runs. Do not
    # collapse repeated pre-TB samples across a timer interruption.
    cmd.extend(['-icount', 'shift=3,align=off,sleep=on'])
    for event in power.TRACE:
        cmd.extend(['-trace', 'enable='+event])
    immutable, blob, menu = read_inputs(d)
    fixture = reference()['results']['create' if case == 'create' else 'drop']['guest']
    require(immutable == {k: v for k, v in fixture.items() if k not in (ADT, MENU)} and
            apfs.hash_bytes(menu) == fixture[MENU] and tomllib.loads(menu.decode())['entry'][0]['args'] == profile['args'],
            'wrong cycle files or serial boot arguments')
    if case != 'create':
        menu += b'\n'*(len(MODES[0])-len(MODES[1]))
    return inputs, cmd, (immutable, blob, menu)


def install(d, old, new):
    # Only the new private synthetic FAT is changed, not variables, firmware,
    # the loader, code, trust bundle, root image, NVMe, or any real ESP.
    require(old[0] == new[0] and all(len(a) == len(b) for a, b in zip(old[1:], new[1:], strict=True)) and
            read_inputs(d) == old, 'previous guest input changed or FAT size mismatch')
    for name, prior, replacement in zip((ADT, MENU), old[1:], new[1:], strict=True):
        path = d/'synthetic'/name
        require(path.resolve(strict=True) == path and path.stat().st_nlink == 1 and
                len(prior) == len(replacement), 'private FAT file identity or size')
        if prior != replacement:
            with tempfile.NamedTemporaryFile(dir=d, delete=False) as f:
                f.write(replacement)
                f.flush()
                os.fsync(f.fileno())
            os.replace(f.name, path)
    require(read_inputs(d) == new, 'failed FAT readback')


def preflight(d, medium, inputs, case, token, seed, before, prior, *, ticket=False):
    # No reissue of the declaration unless the active guest has already
    # detached, flushed, stopped and returned to the prompt on read-only md0.
    require(type(medium) is c2.DataMedium, 'only a private temporary drive')
    log = (d/'serial.log').read_bytes().decode('ascii', 'replace').replace('\r', '')
    require(log.count('UEFI firmware (version edk2-') == power.ROLL.index(case)+1, 'unexpected firmware count')
    current = log[log.rindex('UEFI firmware (version edk2-'):]
    store.console(current, case, token)
    report, s, pcs = inputs
    raw = block.unique_entries((d/'cpu.log').read_text())
    start = f' PC={s[commit.BEGIN]:016x} '
    require(raw.count(start) == power.ROLL.index(case)+1, 'missing exclusive store interval')
    active = raw.rsplit(start, 1)[1]
    events = data.records(active, s, commit.EVENT)
    require(len(events) == 3 and events == data.records(active, s, '_cycle_observe') and events[-1][-1] == 1,
            'no independent stop checkpoint before restage')
    after = medium.snapshot()
    mode = 'create' if case == 'create' else 'reopen'
    # Retain the actual firmware reads, early XNU policy and write-fence
    # checks even on the live inter-boot handoff, not only in offline replay.
    boundaries = [m.start() for m in power.PSCI.finditer(raw) if int(m[1], 16) == 0x80000000]
    require(len(boundaries) == power.ROLL.index(case)+1, 'firmware PSCI count')
    cpu = raw[boundaries[-1]:]
    observed = guest.trace.verify_startup(current, cpu, report, s, guest.INIT, True)
    marker = commit.verify(mode, cpu, s, observed, before, after, seed, prior[0], el0=True, ticket=ticket)
    page = store.file_page(token, after) if case == 'create' else prior[1]
    require(marker and page not in marker and (case == 'create' or marker == prior[0]) and
            (case not in ('drop', 'reopen') or page == store.file_page(token, before)), 'file or marker identity')
    if case == 'reopen':
        require(page == store.file_page(token, after), 'file changed during read')
    store.user_io(active, s, pcs, case, page)
    require(after != before and medium.snapshot() == after, 'medium not stable or no new generation')
    return after, (marker, page)


def capture(work, d):
    before = commit.fresh()
    token = os.urandom(8).hex()
    initial, argv, first = prepare(d, work, 'create', before)
    seed = commit.inputs(work)
    require(token.encode() not in before and token.encode() not in seed and
            not any(token.encode() in p.read_bytes() for p in (d/'synthetic').rglob('*') if p.is_file()),
            'challenge already in guest input')
    record = {'argv': argv, 'serial_tx': [], 'inputs': {}, 'qemu_exit': 0}
    with c2.DataMedium(before) as medium:
        def requests():
            state, active, inputs, prior = before, first, initial, (None, None)
            seen = {claim(first[1])[:2]}
            for case in power.ROLL:
                if case != 'create':
                    with tempfile.TemporaryDirectory(dir=work) as tmp:
                        inputs, cmd, new = prepare(Path(tmp), work, case, state)
                    require(cmd == argv, 'VM model drift')
                    check_transition(first, new, state)
                    key, entropy, _ = claim(new[1])
                    require(all(key != a and entropy != b for a, b in seen) and token.encode() not in new[1]+new[2],
                            'repeated staged input or challenge in FAT')
                    seen.add((key, entropy))
                    require(medium.snapshot() == state, 'late write before restage')
                    install(d, active, new)
                    active = new
                    record['serial_tx'].append('restart')
                    yield 'restart'
                record['inputs'][case] = list(inputs)
                (d/(case+'.adt')).write_bytes(active[1])
                (d/(case+'.toml')).write_bytes(active[2])
                for line in store.requests(case, token):
                    record['serial_tx'].append(line)
                    yield line
                state, prior = preflight(d, medium, inputs, case, token, seed, state, prior)
                (d/(case+'.zlib')).write_bytes(zlib.compress(state, 1))
                print('stopped:', case, apfs.hash_bytes(state), flush=True)
            record['serial_tx'].append('off')
            yield 'off'
        pid = guest.exchange(d, store.bind_medium(argv, medium, before), requests(), shutdown=True)
        require(medium.snapshot() == store.read_snapshot(d/'empty.zlib'), 'writes after last stop')
        (d/'run.json').write_text(json.dumps(record | {'qemu_pid': pid}, indent=2)+'\n')


def compare(boots):
    require(set(boots) == set(power.ROLL), 'missing warm boot')
    order = [boots[k] for k in power.ROLL]
    first, second, *rest = order
    require(all(len({r[key] for r in order}) == len(order) for key in ('seed', 'adt', 'claim', 'output', 'next')) and
            first['input'] not in {r['output'] for r in order} and first['claim'] not in {r['next'] for r in order},
            'repeated staged entropy, ADT or generation')
    require(first['menu'] != second['menu'] and all(r['menu'] == second['menu'] for r in rest) and
            all((a['output'], a['next']) == (b['input'], b['claim']) for a, b in itertools.pairwise(order)),
            'menu drift or broken medium/claim chain')
    for i, row in enumerate(order):
        shutdown = row['power']
        last = i == len(order)-1
        require(row['controller_stopped'] and row['writes'] > 0 and row['flushes'] > 0 and
                shutdown['scratch_flags'] == 0 and shutdown['normal_sync'] and
                shutdown['how'] == (8 if last else 0) and shutdown['psci'] == hex(power.OFF if last else power.RESET),
                'incomplete commit, detach or shutdown')


def inspect(work, d):
    saved = json.loads((d/'run.json').read_text())
    token = saved['serial_tx'][1].removeprefix('put ')
    tx = [line for k in power.ROLL for line in (*store.requests(k, token), power.command(k, rolling=True))]
    pid = saved['qemu_pid']
    require(set(saved) == {'argv', 'serial_tx', 'inputs', 'qemu_exit', 'qemu_pid'} and
            type(pid) is int and pid > 0 and saved['serial_tx'] == tx and type(saved['qemu_exit']) is int and
            saved['qemu_exit'] == 0 and
            tuple(saved['inputs']) == power.ROLL, 'unexpected exchange')
    log = (d/'serial.log').read_bytes().decode('ascii', 'replace').replace('\r', '')
    cpu = block.unique_entries((d/'cpu.log').read_text())
    boots = power.split_reset(log, cpu, rolling=True)
    before, marker, page = commit.fresh(), None, None
    results = {}
    require(token.encode() not in before and token.encode() not in commit.inputs(work) and
            all(token.encode() not in p.read_bytes() for p in (d/'synthetic').rglob('*') if p.is_file()),
            'challenge in seed, medium or EFI')
    for case, (serial, trace) in zip(power.ROLL, boots, strict=True):
        with tempfile.TemporaryDirectory(dir=work) as tmp:
            inputs, cmd, (immutable, staged, menu) = prepare(Path(tmp), work, case, before)
        require(cmd == saved['argv'] and saved['inputs'][case] == list(inputs), 'recipe drift')
        actual = (d/(case+'.adt')).read_bytes()
        require(guest.normalized_adt(staged) == guest.normalized_adt(actual) and
                menu == (d/(case+'.toml')).read_bytes() and token.encode() not in actual+menu, 'boot input drift')
        active = immutable, actual, menu
        if case == 'create':
            first = active
        else:
            check_transition(first, active, before)
        after = store.read_snapshot(d/(case+'.zlib'))
        result, marker = store.verify_boot(case, serial, trace, work, before, after, inputs, token, marker,
                                            cycle=True, rolling=True)
        if case == 'create':
            page = store.file_page(token, after)
        if case in ('reopen', 'drop'):
            require(store.file_page(token, before) == page, 'missing earlier payload')
        if case == 'reopen':
            require(store.file_page(token, after) == page, 'unexpected rewrite')
        require(page not in marker and after != before, 'marker conflict or unchanged generation')
        store.user_io(trace, *inputs[1:], case, page)
        key, entropy, _ = claim(actual)
        results[case] = result | {'claim': key.hex(), 'next': data.digest(after[commit.START:commit.END]).hex(),
                                  'seed': apfs.hash_bytes(entropy), 'adt': apfs.hash_bytes(actual),
                                  'menu': apfs.hash_bytes(menu), 'snapshot': sha(d/(case+'.zlib'))}
        before = after
    require(read_inputs(d) == active, 'unexpected final FAT')
    compare(results)
    return {'qemu_pid': pid, 'qemu_exit': 0, 'boots': results, 'fixed': immutable, 'original_file_page': page,
            'kernel_marker_pages': sorted(marker), 'logs': {k: sha(d/k) for k in ('run.json', 'serial.log', 'cpu.log')}}


def run(replay):
    evidence = reference()
    work = (ROOT/evidence['ledger']).resolve(strict=True).parent
    require(work.parent == ROOT/'build' and work.name.startswith('darwin-cycle-') and
            work.stat().st_uid == os.geteuid() and work.stat().st_mode & 0o777 == 0o700 and
            sha(work/'virt-commit-fileset/kernel.macho') == evidence['results']['create']['guest'][
                'EFI/UniXNU/Payloads/kernel.macho'], 'use the recorded private cycle build only')
    d = replay.resolve(strict=True) if replay else Path(tempfile.mkdtemp(prefix='roll-', dir=work))
    require(d.parent == work and d.name.startswith('roll-') and d.stat().st_uid == os.geteuid() and
            d.stat().st_mode & 0o777 == 0o700, 'unexpected rolling capture')
    print('rolling ledger:', d, flush=True)
    if not replay:
        capture(work, d)
    result = inspect(work, d)
    content = json.dumps(result, sort_keys=True, indent=2)+'\n'
    if replay:
        require(content == (d/'verified.json').read_text(), 'rolling replay drift')
    else:
        with (d/'verified.json').open('x') as f:
            f.write(content)
    print('verified:', sha(d/'verified.json'))
