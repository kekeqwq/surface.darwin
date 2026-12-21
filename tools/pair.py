"""TCG only. Real post-vfsinit SourceStorage, ordered scratch APFS over read-only NVMe, audit without owner trust."""
import argparse
import json
import re
import shutil
import tempfile
from pathlib import Path

import apfs
import app
import block
import c2
import nvme
import pair_build
from adt import normalized_adt
from apfs import hash_bytes
from pair_fixture import CASES, FIRST, OFFSETS, PROFILE, SECTORS, SIZES
from r0 import require, sha
from sources import ROOT
from volumes import PAGE

EVENT, READ = '_denali_pair_event', '_denali_pair_read'
SOURCE, LOAD, CREATE = '_native_source_storage_start', '_OSKextLoadKextWithIdentifier', '_native_ufs_source_create'
SERVICE, ROOT_SERVICE = ('__ZN9NativeUfs'+n+'EP9IOService' for n in ('5start', '9startRoot'))
PUBLISH, FREE = '__ZL13publishThreadPvi', '__ZN14NativeUfsBlock4freeEv'
AUDIT, ACCEPT = '_native_owner_root_checkpoint', '_native_owner_root_accepted_checkpoint'
LATE = tuple('__GLOBAL__sub_I_'+name+'.cpp' for name in ('IOBlockStorageDevice', 'NativeUfs', 'NativeRamBlock'))
OPEN, WINDOW, TCG_READ, WINDOW_READ = '_denali_tcg_open', '_denali_window_open', '_denali_tcg_read', '_denali_window_read'
HEADER, FULL, CHECK = '_vr_open_header', '_vr_open', '_vr_verify_block'
IOCTL = '_VNOP_IOCTL'
NEVER = (ACCEPT, apfs.RAM, apfs.MODE, *apfs.GUARD, '_denali_tcg_close', '_denali_window_close', '_IOUUIDMatching',
         '_IOBSDNameMatching', '_mdevadd', '_mdevlookup', '_mdevstrategy', '_devfs_kernel_mount', '_bsdinit_task',
         '_load_init_program', '_load_init_program_at_path', '_panic_with_options')
POINTS = (EVENT, READ, SOURCE, LOAD, CREATE, SERVICE, ROOT_SERVICE, PUBLISH, FREE, AUDIT, *LATE, OPEN, WINDOW, TCG_READ,
          WINDOW_READ, HEADER, FULL, CHECK, IOCTL, app.CONFIG, app.DEVICE, app.REQUEST, app.AUTH, app.BIND, app.POLICY,
          '_vfsinit', '_vfs_fsadd', '_IOSetRecoveryBoot', '_boot_progress_poll', *NEVER)
GUARD_PANIC = 'Denali TCG: refusing recovery boot request @%s:%d'
PANICS = {'match': 'rootvp not authenticated after mounting @%s:%d',
          'bad-policy': 'SourceStorage: root policy handoff or authentication failed @%s:%d',
          'bad-table': 'SourceStorage: SP11 NVMe %s failed (root step %u: %s) @%s:%d'}
BASE = FIRST//8
STARTS = tuple(BASE+x//PAGE for x in OFFSETS)
LENGTHS = tuple(SIZES.values())


def parse(cpu, symbols):
    """Keep all calls, including the output view passed to vr_open in x5."""
    names = {pc: n for n, pc in symbols.items()}
    require(len(names) == len(symbols), 'aliased pair checkpoints')
    rows = []
    for match in re.finditer(r'^ PC=([\da-f]{16}) X00=(\w+) X01=(\w+)\nX02=(\w+) X03=(\w+) X04=(\w+)\nX05=(\w+)',
                             cpu, re.MULTILINE):
        pc, *fields = (int(v, 16) for v in match.groups())
        rows.append((names.get(pc, 'physical'), tuple(fields)))
    require(len(rows) == cpu.count(' PC=') and [n for n, _ in rows if n == 'physical'] == ['physical'],
            'incomplete CPU record or wrong entry placement')
    return rows


def firmware(text, *, sectors=SECTORS):
    lines = [s for s in text.splitlines() if s.startswith('pci_nvme_')]
    admin = [s for s in lines if re.fullmatch(r"pci_nvme_admin_cmd cid \d+ sqid 0 opc 0x[156] opname 'NVME_ADM_CMD_\w+'", s)]
    other = [s for s in lines if not s.startswith('pci_nvme_admin_cmd')]
    require(len(lines) == len(admin)+len(other) == text.count('pci_nvme_') and admin and other and not len(other)%2,
            'unrecognized firmware bus events')
    for a, b in zip(other[::2], other[1::2], strict=True):
        cmd = re.fullmatch(r"pci_nvme_io_cmd cid (\d+) nsid 0x1 sqid [12] opc 0x2 opname 'NVME_NVM_CMD_READ'", a)
        read = re.fullmatch(r'pci_nvme_read cid (\d+) nsid 1 nlb (\d+) count (\d+) lba 0x([0-9a-f]+)', b)
        require(cmd and read and cmd[1] == read[1] and 0 < int(read[2])*512 == int(read[3]) and
                int(read[4], 16)+int(read[2]) <= sectors, 'unexpected firmware I/O')


def kernel_bus(cpu, case, start, stop, pages):
    before, boundary, after = cpu.partition(' PC=')
    firmware(before)
    early = case == 'bad-policy'
    require(boundary and after.count(start) == int(not early) and after.count(stop) == 1 and
            (early or after.index(start) < after.index(stop)) and 'pci_nvme_' not in after.partition(start)[0] and
            'pci_nvme_' not in after.partition(stop)[2], 'early or late bus activity')
    return nvme.check_bus(cpu, after, 0 if early else 10+len(pages), pages, pair=True)


def prefix():
    ops = [(BASE, 1)]
    for start, size in zip(STARTS[2:], LENGTHS, strict=True):
        pages = size//(128*PAGE)
        ops += [(start+i, min(32, pages-i)) for i in range(0, pages, 32)]
    return ops


def transfers(case, rows, devices, views, crypto):
    """Reconstruct every request, copied page, verifier input and completion in order, independently of counters."""
    require(case in CASES, 'unknown pair')
    expected = [] if case == 'bad-policy' else prefix()
    need, results, checks, pages = [], [], [], []
    read_calls = []
    counts = [0, 0]
    for name, r in rows:
        if name == app.REQUEST:
            dev, buf, sector, n = r[:4]
            require(not (need or checks or results or expected or read_calls) and dev in devices and buf and r[5],
                    'overlapping or invalid request')
            i = devices.index(dev)
            require(0 <= sector and 0 < n <= LENGTHS[i]//512-sector, 'request outside the selected window')
            counts[i] += 1
            first, end = sector//8, (sector+n+7)//8
            need = [(STARTS[i]+j, min(32, end-j), i, j) for j in range(first, end, 32)]
            failed = case == 'bad-media' and i == 1 and first == 0
            if failed:
                results.append((10, 0, 5, PAGE))
            results.append((9, dev, 0xe00002c1 if failed else 0, 0 if failed else 512*n))
        elif name == READ:
            lun, lba, n, dst = r[:4]
            require(not checks and not read_calls and not lun and 0 < n <= 32 and dst, 'invalid or overlapping snapshot')
            if expected:
                require(not need and (lba, n) == expected.pop(0), 'manifest or external table range')
            else:
                require(need and (lba, n) == need[0][:2], 'transport not covered by a request')
                _, _, i, index = need.pop(0)
                verified = 1 if case == 'bad-media' and i == 1 and not index else n
                checks = [(views[i], index+j, dst+j*PAGE, PAGE, crypto) for j in range(verified)]
            read_calls = [(lba-BASE+j, dst+j*PAGE) for j in range(n)]
        elif name == TCG_READ:
            require(read_calls and r[:2] == read_calls.pop(0), 'command page or snapshot pointer')
            pages.append(r[0])
        elif name == CHECK:
            require(not read_calls and checks and checks.pop(0) == r[:5], 'wrong view, data, index, length or provider')
        elif name == EVENT and r[0] in (9, 10):
            require(not expected and not need and not read_calls and not checks and results and results.pop(0) == r[:4],
                    'wrong integrity result or completion')
    require(not (expected or need or read_calls or checks or results), 'incomplete read or verification')
    if case in ('match', 'foreign'):
        require(all(counts), 'both APFS children must actually service requests')
    elif case == 'bad-media':
        require(not counts[0] and counts[1] and any(n == EVENT and r[0] == 10 for n, r in rows), 'missing data refusal')
    else:
        require(not any(counts), 'I/O on a refused window')
    return pages, counts


def lifecycle(case, events, devices, started, freed):
    """The OS wait can still be asleep when BSD has already mounted and panicked."""
    require(case in CASES, 'pair lifecycle')
    if case == 'bad-policy':
        require(not (events or devices or started or freed), 'driver reached before both signatures')
        return
    require(len(devices) == len(set(devices)) == 2 and all(devices), 'two configured objects')
    os_disk, aux = devices
    initial = [(1, 0, 1, 2), (2, 2, 1, 0), (3, 0, os_disk, 1)]
    if case == 'bad-table':
        require(not started and freed == [aux, os_disk] and events == initial+[
                (4, 1, aux, 0), (4, 0, os_disk, 1), (5, 1, 1, 4)], 'rollback of partially prepared pair')
        return
    initial.append((3, 1, aux, 2))
    if case == 'bad-media':
        require(started == [aux] and freed == [os_disk] and events == initial+[
                (6, 1, aux, 0), (4, 0, os_disk, 1), (7, 5, 1, 1)], 'retain started child on media timeout')
        return
    initial.append((6, 1, aux, 1))
    end = [(6, 0, os_disk, 1), (7, 0, 2, 2)]
    require(started == [aux, os_disk] and not freed and events[:5] == initial and
            (events[5:] == end or case == 'match' and events[5:] in ([], end[:1])), 'SystemOS before OS, then both ready')


def recovery(case, rows):
    # This is the missing-media path. It can request NVRAM changes, so only the throwaway firmware may see it.
    calls = [(i, r[:3]) for i, (n, r) in enumerate(rows) if n == '_IOSetRecoveryBoot']
    if case not in ('foreign', 'bad-media'):
        require(not calls, 'unexpected recovery request')
        return
    dispatch = [i for i, (n, r) in enumerate(rows) if n == EVENT and r[0] == 7]
    require(len(calls) == len(dispatch) == 1 and dispatch[0] < calls[0][0] and calls[0][1] == (2, 0, 1),
            'missing-media recovery before the publisher finished, or no timeout')


def verify(case, cpu, symbols, observed, raw, report, key):
    base = int(report['base'], 16)
    rows = parse(cpu, symbols)
    def rec(name):
        return [r for n, r in rows if n == name]
    def string(address):
        pos = address-base
        require(0 <= pos < len(raw), 'non-static format string')
        return raw[pos:raw.index(b'\0', pos, pos+256)].decode('ascii')
    def marker(name):
        return f' PC={symbols[name]:016x} '
    early, table, bad, match = (case == n for n in ('bad-policy', 'bad-table', 'bad-media', 'match'))
    published = not early and not table
    guard_stop = report['profile'] == 'virt-guard' and case in ('foreign', 'bad-media')
    panic = GUARD_PANIC if guard_stop else PANICS.get(case)
    require(not set(NEVER).intersection(observed), 'unexpected root fallback, store, owner acceptance or user startup')
    # The publisher, APFS registration and root search race; within each chain all ordering constraints remain strict.
    boot = c2.boot_steps()[:-2]+['_vfsinit', SOURCE, LOAD, app.POLICY, HEADER]
    if not early:
        boot.extend((*LATE, CREATE, SERVICE, ROOT_SERVICE, OPEN, WINDOW, EVENT, READ, TCG_READ, WINDOW_READ, app.CONFIG, FULL))
    if published:
        boot.extend((PUBLISH, app.DEVICE, app.REQUEST, CHECK))
    gates = ['_IOKitBSDInit', '_IOFindBSDRoot'] if published else []
    if match:
        gates.extend(('_vfs_mountroot', '_VFS_ROOT', '_IOSecureBSDRoot', app.BIND, app.AUTH, AUDIT))
    if guard_stop:
        gates.extend(('_IOSetRecoveryBoot', '_denali_recovery_stop'))
    if panic:
        gates.extend(('_panic', '_panic_trap_to_debugger'))
    control = set(boot+gates).union(LATE, [PUBLISH, app.DEVICE, app.REQUEST, CHECK, CREATE, SERVICE, ROOT_SERVICE, OPEN, WINDOW,
        READ, TCG_READ, WINDOW_READ, app.CONFIG, FULL, '_IOKitBSDInit', '_IOFindBSDRoot', '_vfs_mountroot', '_VFS_ROOT',
        '_IOSecureBSDRoot', app.BIND, app.AUTH, AUDIT, '_panic', '_panic_trap_to_debugger'])
    require([n for n in observed if n in boot] == boot and [n for n in observed if n in gates] == gates and
            control.intersection(observed) == set(boot+gates), 'BSD or storage checkpoint order')
    require(all(len(rec(n)) == 1 for n in [SOURCE, app.POLICY, '_vfsinit', *(() if early else (*LATE, CREATE, SERVICE,
            ROOT_SERVICE, OPEN, WINDOW)), *((PUBLISH, '_IOFindBSDRoot') if published else ())]), 'repeated startup')
    loads = [string(r[0]) for r in rec(LOAD)]
    require(loads == ['com.apple.iokit.IOStorageFamily']+['com.apple.filesystems.apfs']*(not early) and
            (early or cpu.rfind(marker(HEADER)) < cpu.rfind(marker(LOAD)) < cpu.index(marker(LATE[0]))), 'family or APFS load')
    headers = rec(HEADER)
    require(len(headers) == 2 and headers[0][0]%PAGE == 64 and headers[1][0] == headers[0][0]+544 and
            all(h[1:5] == (544, headers[0][2], 1, headers[0][4]) for h in headers) and headers[0][4] and
            len(key) == 395 and base <= headers[0][2] and raw.startswith(key, headers[0][2]-base), 'two signed headers')
    configs, opens = rec(app.CONFIG), rec(FULL)
    devices, views = [r[0] for r in configs], [r[5] for r in opens]
    require(len(configs) == len(opens) == len(set(views)) == (0 if early else 2), 'wrong policy count')
    for i, (config, opened) in enumerate(zip(configs, opens, strict=True)):
        size = 544+LENGTHS[i]//128
        require(config[2:4] == (STARTS[i]*PAGE, LENGTHS[i]) and not opened[0]%PAGE and opened[1] == size and
                opened[2] == opened[0]+((size+PAGE-1)//PAGE)*PAGE and opened[3:5] == (1, headers[0][4]) and
                opened[5] == devices[i]+0xf8, 'full policy size, protection region, provider or view field')
    events = [r[:4] for r in rec(EVENT)]
    print(case, 'lifecycle:', [(k, a, c) for k, a, _, c in events if k not in (8, 9, 10)])
    lifecycle(case, [r for r in events if r[0] not in (8, 9, 10)], devices, [r[0] for r in rec(app.DEVICE)],
              [r[0] for r in rec(FREE)])
    recovery(case, rows)
    if not early:
        require(rec(SERVICE)[0][:2] == rec(ROOT_SERVICE)[0][:2] and all(row[1] == rec(SERVICE)[0][0] for row in rec(app.DEVICE)),
                'different owner for the published windows')
    if published:
        order = [(n, r[0]) for n, r in rows if n == app.DEVICE or (n == EVENT and r[0] in (3, 6))]
        require(order[:3] == [(EVENT, 3), (EVENT, 3), (app.DEVICE, devices[1])] and
                (bad or order[3:5] == [(EVENT, 6), (app.DEVICE, devices[0])]), 'OS start before SystemOS media')
    pages, counts = transfers(case, rows, devices, views, headers[0][4])
    require(len(rec('_boot_progress_poll')) == len(rec(CHECK))-sum(e[0] == 10 for e in events), 'successful block count')
    io = rec(TCG_READ)
    require([r[1:3] for r in rec(WINDOW_READ)] == [r[:2] for r in io] and
            all(r[0] == rec(WINDOW)[0][0] for r in rec(WINDOW_READ)), 'window DMA handoff')
    stop = '_panic' if case in PANICS else '_IOSetRecoveryBoot'
    bus = kernel_bus(cpu, case, marker(WINDOW), marker(stop), pages)
    print('NVMe reads', len(bus['read_lba_count']), 'requests', counts, 'block checks', len(rec(CHECK)))
    require([string(r[0]) for r in rec('_panic')] == ([panic] if panic else []), 'unexpected stop')
    audit = [r for r in events if r[0] == 8]
    if match:
        require(len(audit) == len(rec(AUDIT)) == len(rec(app.BIND)) == len(rec('_vfs_mountroot')) == 1 and
                '_vfs_fsadd' in observed, 'expected one APFS root audit')
        _, selected, mounted, flags = audit[0]
        auth = [r for r in rec(IOCTL) if r[1] == 0x80046833]  # _IOW('h', 51, uint32_t) from bsd/sys/fsctl.h
        require(len(auth) == 1 and auth[0][0] and auth[0][2:4] == (0, 0) and rec(IOCTL)[-1] == auth[0] and
                cpu.index(marker('_IOSecureBSDRoot')) < cpu.rfind(marker(IOCTL)) < cpu.index(marker(app.BIND)) and
                flags == 3 and 0 < selected == mounted == rec(app.BIND)[0][0] < 0xffffffff and
                rec(AUDIT)[0][:3] == (80, 1, mounted) and rec(app.AUTH)[-1][0] == devices[0] and
                all(r[1] == rec(app.AUTH)[0][1] and r[2] == 0 for r in rec(app.AUTH)), 'root ioctl, binding or EAUTH')
    else:
        require(not audit and not rec(IOCTL), 'unselected device reached root ioctl')
    return {'case': case, 'panic': panic, 'published': len(rec(app.DEVICE)), 'discarded': len(rec(FREE)),
            'controller_opened': not early, 'writes': bus['writes'], 'flushes': bus['flushes'],
            'read_only_apfs_root': match, 'device_and_verified_provider_match': match,
            'fs_ioc_kernel_rootauth_errno': rec(AUDIT)[0][0] if match else None, 'accepted': False,
            'block_integrity_error': any(e[0] == 10 for e in events), 'same_snapshot_verification': bool(pages and published),
            'both_media_ready_before_selector_timeout': case == 'foreign'}


def exercise(out, case, *, replay=False, single=False, guarded=False, observer=None):
    require(not guarded or observer is not None, 'guard execution needs NVRAM monitoring')
    profile = 'virt-guard' if guarded else PROFILE
    tag = ('guard-' if guarded else 'control-') if observer is not None else ''
    prefix = 'pair-'+tag+('single-' if single else '')+case
    stamp, console, trace = (ROOT/'build'/(prefix+s) for s in ('.json', '-console.log', '-trace.log'))
    with tempfile.TemporaryDirectory(prefix='denali-pair-') as w:
        tmp = Path(w).resolve()
        report = c2.stage(tmp, out, True, pair_case=case, recovery_guard=guarded)
        require(report['profile'] == profile and report['adt_keys'] == ['RootPolicies', 'TrustCache'] and
                report['branches'] == 0 and ' rd=' not in report['args'], 'unexpected root pair profile')
        extra = observer.points(guarded) if observer is not None else ()
        symbols = c2.addresses(out/profile/'mach.development.bcm2837', report['text_delta'], (*POINTS, *extra))
        if observer is not None:
            observer.setup(symbols, case, adt=(tmp/'synthetic/EFI/UniXNU/Payloads/kernel.macho.adt').read_bytes())
        if replay:
            log, cpu = console.read_text(), trace.read_text()
        else:
            log, cpu = c2.trace(tmp, symbols, False, prefix, 'cortex-a710', nvme=True)
        adt = (tmp/'synthetic/EFI/UniXNU/Payloads/kernel.macho.adt').read_bytes()
        inputs = {'staged': report, 'console': sha(console), 'trace': sha(trace), 'normalized_adt': hash_bytes(normalized_adt(adt))}
        require(sha(tmp/'mock.raw') == report['disk_sha256'], 'read-only pair changed')
        if replay:
            require(json.loads(stamp.read_text()) == inputs, 'pair inputs or logs changed')
        # Check external device activity before any CPU-only deduplication.
        external = observer.external(cpu) if observer is not None else None
        cpu = block.unique_entries(cpu)
        if observer is not None:
            observer.returns(cpu, symbols)
        observed = c2.verify(log, cpu, report, symbols)
        raw = (out/(profile+'-fileset')/'kernel.macho').read_bytes()
        require(hash_bytes(raw) == report['sha256'], 'wrong fileset')
        result = verify(case, cpu, symbols, observed, raw, report, (out/PROFILE/'fixtures/anchor.bin').read_bytes())
        if observer is not None:
            result['recovery'] = observer.check(case, guarded, parse(cpu, symbols), raw, int(report['base'], 16))
            result['recovery'].update(external)
        if not replay:
            stamp.write_text(json.dumps(inputs, indent=2)+'\n')
        return result, inputs


def controls(stamps):
    require(tuple(stamps) == CASES, 'incomplete control set')
    ref = stamps['match']
    for name, entry in stamps.items():
        changed = {k for k in ref['staged'].keys() | entry['staged'].keys() if ref['staged'].get(k) != entry['staged'].get(k)}
        require(changed == ({'policies_sha256'} if name == 'bad-policy' else {'disk_sha256'} if name in ('bad-media', 'bad-table')
                            else set()) and (ref['normalized_adt'] != entry['normalized_adt']) == (name == 'foreign'),
                'unexpected change between pair controls')
    require(len({entry['staged']['disk_sha256'] for entry in stamps.values()}) == 3, 'missing disk mutation')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('workspace', type=Path)
    parser.add_argument('--build', action='store_true')
    parser.add_argument('--case', choices=CASES)
    parser.add_argument('--record', action='store_true')
    parser.add_argument('--replay', action='store_true')
    args = parser.parse_args()
    require(not (args.replay and (args.case or args.build or args.record)) and not (args.case and args.record),
            'record only a complete fresh run')
    out = args.workspace.resolve(strict=True)/'out'
    require(shutil.disk_usage(out).free > 10*2**30, 'less than 10 GiB free; stop')
    apfs.storage_inputs(out)
    if args.build:
        pair_build.build(out)
    report = pair_build.audit(out)
    report['host'] = pair_build.host(out)
    if args.build and not (args.case or args.record):
        return
    if args.case:
        print(exercise(out, args.case, single=True)[0])
        return
    runs = {case: exercise(out, case, replay=args.replay) for case in CASES}
    controls({case: stamp for case, (_, stamp) in runs.items()})
    report.update(profile=PROFILE, cases=[result for result, _ in runs.values()], fileset=sha(out/(PROFILE+'-fileset')/'kernel.macho'),
                  scope='Two synthetic APFS volumes, read-only TCG NVMe; original SourceStorage, no real OS or SystemOS. '
                        'Root audit only. EAUTH enforced, no user execution or install authority.')
    content = json.dumps(report, sort_keys=True, indent=2)+'\n'
    evidence = ROOT/'evidence/pair-tcg.json'
    if args.record:
        evidence.write_text(content)
    require(evidence.read_text() == content, 'root pair evidence drift')
    print('PASS: ordered synthetic windows, post-vfsinit activation, APFS root selected; EAUTH enforced')


if __name__ == '__main__':
    main()
