"""Cross-process APFS persistence test. Only the in-process synthetic DataMedium is writable; no device input."""
import argparse
import json
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path

import apfs
import block
import bootstrap
import c2
import collection
import data
import runtime
from adt import normalized_adt
from apfs import PAGE, SIZE, hash_bytes
from r0 import CORE, require, sha
from sources import ROOT

from probe import run

PROFILE = 'virt-commit'
CASES = ('create', 'bad-claim', 'reopen')
PAGES = SIZE//PAGE
BLOCKS = PAGES+2
WINDOW = BLOCKS*PAGE
FIRST, SECTORS = data.FIRST, data.SECTORS
START = FIRST*512
END = START+WINDOW
EVENT = '_denali_commit_event'
BEGIN = '_denali_commit_begin'
STOP = '_denali_commit_stop'
FENCE = '_sp11_nvme_arm_write_fence'
POINTS = (*apfs.POINTS, EVENT, BEGIN, STOP, FENCE, '_sp11_nvme_probe_ecam', '_sp11_nvme_init', '_sp11_nvme_read',
          '_sp11_nvme_write', '_sp11_nvme_flush', '_sp11_nvme_parse_gpt', data.DIRECT, '_unmount')
PROBES = ('apfs_mount.c', 'virt_apfs.cpp', 'virt_commit.cpp', 'virt_data.cpp')
MARKER = b'Denali-Memory-2\n'


def tables():
    if str(ROOT/'tests') not in sys.path:
        sys.path.insert(0, str(ROOT/'tests'))
    from test_disk import Geometry, Part, guid, snapshot
    g = Geometry('C2ApfsOnly', 1, 512, SECTORS, guid(820))
    part = Part(7, guid(821), guid(822), FIRST, END//512-1, 'C2Overlay')
    pair = snapshot(g, (part,))
    mbr = data.tables()[0][:512]
    return mbr+pair.primary, pair.backup


def fresh():
    primary, backup = tables()
    disk = bytearray(SECTORS*512)
    disk[:len(primary)] = primary
    disk[-len(backup):] = backup
    disk[START-PAGE:START] = b'\x53'*PAGE
    disk[END:END+PAGE] = b'\xca'*PAGE
    return bytes(disk)


def store_header(seed):
    require(len(seed) == 32, 'logical seed digest size')
    fields = struct.pack('<8sIIQ32sI', b'SHNGDATA', 1, 64, PAGES, seed, 1)
    return fields+struct.pack('<I', zlib.crc32(fields))+bytes(PAGE-64)


def inputs(out):
    dest = out/apfs.PROFILE
    seed = apfs.unpack((dest/'seed.bin').read_bytes())
    info = json.loads((dest/'fixture.json').read_text())
    require(seed.count(b'Denali-Memory-1\n') == 1 and MARKER not in seed and hash_bytes(seed) == info['sha256'] and
            apfs.superblocks(seed)['uuid'] == info['uuid'], 'immutable seed identity or marker')
    return seed


def generated(out):
    seed = data.digest(inputs(out))
    primary, backup = tables()
    values = {'primary_hash': data.digest(primary), 'backup_hash': data.digest(backup), 'blank_hash': data.digest(bytes(WINDOW)),
              'header_hash': data.digest(store_header(seed)), 'zero_hash': data.digest(bytes(PAGE)), 'expected_seed': seed}
    header = ''.join('static const uint8_t '+name+'[32] = {'+','.join(map(str, value))+'};\n' for name, value in values.items())
    original = ROOT/'probe/virt_data.cpp'
    require(sha(original) == json.loads((ROOT/'evidence/data-tcg.json').read_text())['driver'], 'QEMU bus source drift')
    text = original.read_text()
    bus = text[text.index('// Keep the mappings'):text.index('    // Even the reset case')]
    for old, new in [('unsigned inspect(bool alternate)', 'unsigned controller()'), ('"C2DataOnly"', '"C2ApfsOnly"'),
                     ('count > Lbas', 'count > sizeof(scratch)/512')]:
        bus = apfs.substitute(bus, old, new)
    require('sp11_nvme_init(' in bus and 'sp11_nvme_parse_gpt(' in bus and 'sp11_nvme_write(' not in bus and
            'sp11_nvme_arm_write_fence(' not in bus and bus.endswith('return 10;\n'), 'unexpected controller scope')
    return {'commit_fixture.h': header, 'commit_bus.inc': bus+'    return 0;\n}\n'}


def members(out):
    stage = out/'tree/build/sp11-stage2'
    archive, core = stage/'libSP11Nvme.a', stage/'sp11_nvme_core.o'
    inputs = json.loads((ROOT/'evidence/xnu.json').read_text())['build']['archives']
    require(sha(archive) == inputs[archive.name]['sha256'] and core.read_bytes() == subprocess.check_output(
        ['xcrun', 'ar', 'p', archive, core.name], timeout=30), 'NVMe core origin')
    return [*apfs.members(out)[:2], out/PROFILE/'virt_apfs.o', core, out/PROFILE/'virt_commit.o']


def build(out):
    tree, dest = out/'tree', out/PROFILE
    require(shutil.disk_usage(out).free > 10*2**30, 'less than 10 GiB free; stop')
    dest.mkdir(exist_ok=True)
    for name, text in generated(out).items():
        (dest/name).write_text(text)
    files = apfs.compile_units(out, commit=True)
    archive = dest/'libDenaliVirtCommit.a'
    archive.unlink(missing_ok=True)
    env = dict(runtime.environment(), ZERO_AR_DATE='1')
    subprocess.run(['xcrun', 'ar', 'rcs', archive, *members(out)], env=env, check=True, timeout=60)
    kernel = dest/'mach.development.bcm2837'
    cmd = bootstrap.link_argv(tree, files, kernel, PROFILE)
    (dest/'link.argv.json').write_text(json.dumps(cmd, indent=2))
    with (dest/'link.log').open('w') as log:
        result = subprocess.run(cmd, cwd=tree, env=env, timeout=180, check=False, stdout=log, stderr=subprocess.STDOUT)
    require(not result.returncode, (dest/'link.log').read_text()[-2800:])
    seal = tree/'scripts/seal-source-crypto-kernel.py'
    require(sha(seal) == sha(CORE/'scripts'/seal.name), 'kernel sealer drift')
    subprocess.run([sys.executable, '-B', seal, kernel], cwd=tree, env=env, check=True, timeout=120)
    report = bootstrap.verify_kernel(kernel, PROFILE)
    report.update(archive=sha(archive), probe={name: sha(ROOT/'probe'/name) for name in PROBES})
    (dest/'verified.json').write_text(json.dumps(report, indent=2)+'\n')
    print('linked', report['sha256'])
    collection.build(out, PROFILE, *collection.inputs(False))


def audit(out):
    tree, dest = out/'tree', out/PROFILE
    kernel = dest/'mach.development.bcm2837'
    archive = dest/'libDenaliVirtCommit.a'
    report = bootstrap.verify_kernel(kernel, PROFILE)
    report.update(archive=sha(archive), probe={name: sha(ROOT/'probe'/name) for name in PROBES})
    require(json.loads((dest/'verified.json').read_text()) == report, 'commit probe provenance')
    sources = {**apfs.sources(out, commit=True), **generated(out)}
    for name, text in sources.items():
        require((dest/name).read_text() == text, 'commit generated source drift: '+name)
    for cmd, _ in apfs.commands(out, commit=True):
        obj = Path(cmd[cmd.index('-o')+1])
        require(json.loads((dest/(obj.name+'.argv.json')).read_text()) == cmd, 'commit compiler command')
    names = [s for s in run('xcrun', 'ar', 't', archive).splitlines() if s.endswith('.o')]
    require(names == [p.name for p in members(out)] and all(
        subprocess.check_output(['xcrun', 'ar', 'p', archive, p.name], timeout=30) == p.read_bytes() for p in members(out)),
        'commit archive membership')
    files = [Path(x) for x in (tree/bootstrap.OBJ/'link.filelist').read_text().splitlines()]
    require(bootstrap.link_argv(tree, files, kernel, PROFILE) == json.loads((dest/'link.argv.json').read_text()),
            'commit link command')
    link_map = kernel.with_suffix('.map').read_bytes().decode(errors='replace')
    index, = re.findall(r'^\[\s*(\d+)\] .*libDenaliVirtCommit\.a\(virt_commit\.o\)$', link_map, re.MULTILINE)
    require('apfs_nostore.o' not in link_map and set(re.findall(rf'\[\s*{index}\] (_native_ufs_\w+)$', link_map,
            re.MULTILINE)) == {apfs.MODE, *apfs.GUARD}, 'synthetic store provider')
    return {'kernel': report['sha256'], 'archive': report['archive'], 'members': names, 'probe': report['probe'],
            'seed': hash_bytes(inputs(out)), 'generated': {name: sha(dest/name) for name in sources}}


def prefix_ops():
    return ([(2, 0, 34), (2, SECTORS-33, 33)]+[(2, i, 1) for i in range(1, 34)]+
            [(2, i, min(256, END//512-i)) for i in range(FIRST, END//512, 256)])


def bus(case, early, interval, late, *, ticket=False):
    require(type(ticket) is bool and not (ticket and case == 'bad-claim'), 'not a ticket readback arm')
    require(case in CASES and 'pci_nvme_' not in late and not any(k in early for k in ('pci_nvme_write', 'pci_nvme_flush')),
            'out-of-scope store I/O')
    firmware = re.findall(r'^pci_nvme_io_cmd .*? opc 0x([0-9a-f]+) ', early, re.MULTILINE)
    require(len(firmware) == early.count('pci_nvme_io_cmd') and all(op == '2' for op in firmware), 'firmware mutation')
    rows = [line for line in interval.splitlines() if 'pci_nvme_' in line]
    ops = []
    for line in rows:
        if line.startswith('pci_nvme_flush_ns'):
            ops.append((0, 0, 0))
        elif line.startswith(('pci_nvme_write ', 'pci_nvme_read ')):
            match = re.search(r' nlb (\d+) count \d+ lba (0x[\da-f]+)$', line)
            require(match, 'QEMU transfer format')
            ops.append((1 if line.startswith('pci_nvme_write ') else 2, int(match[2], 16), int(match[1])))
    require(rows == list(data.bus_lines(ops)), 'command or CID / NSID / length mismatch')
    initial = prefix_ops()
    require(ops[:len(initial)] == initial, 'incomplete GPT or store identity read')
    if case == 'bad-claim':
        require(len(ops) == len(initial), 'invalid claim must stop before the fence')
        return []
    read_header = (2, FIRST, 8)
    flush = (0, 0, 0)
    header = [(1, FIRST+8, 8), flush, (1, FIRST, 8), flush] if case == 'create' else [(2, FIRST+8, 8)]
    initial += initial[:2]+[read_header]+header+initial[:2]
    suffix = [flush]
    if ticket:
        # Two GPT reads and all 8194 pages, strictly after the last Flush.
        suffix += prefix_ops()[:2]+prefix_ops()[35:]
        require(len(suffix) == 260, 'unexpected final scan geometry')
    require(ops[:len(initial)] == initial and ops[-len(suffix):] == suffix, 'overlay negotiation or final flush')
    body = ops[len(initial):-len(suffix)]
    for op, first, n in body:
        require(op in (1, 2) and first % 8 == n % 8 == 0 and 0 < n <= 256 and FIRST+8 <= first <= END//512-n and
                (first != FIRST+8 or (op, n) == (1, 8)), 'unexpected post-open transfer')
    writes = [(n, b) for op, b, n in ops if op == 1]
    require(0 < len(writes) <= 2048 and sum(n//8 for n, _ in writes) <= 4096 and
            sum(op == 2 for op, _, _ in ops) <= 4096, 'bounded request budget')
    return ops[len(prefix_ops()):]


def check_overlay(seed, before, after, ops):
    require(len(before) == len(after) == SECTORS*512 and before[:START] == after[:START] and before[END:] == after[END:],
            'GPT, guards or unused space changed')
    window = memoryview(after)[START:END]
    require(window[:PAGE] == store_header(data.digest(seed)), 'unexpected overlay header, generation, seed or CRC')
    bits = int.from_bytes(window[PAGE:2*PAGE], 'little')
    prev = int.from_bytes(before[START+PAGE:START+2*PAGE], 'little')
    writes = {b//8-FIRST//8+i for op, b, n in ops if op == 1 for i in range(n//8)}
    pages = {i-2 for i in writes if 2 <= i < BLOCKS}
    require(pages and bits == (prev | sum(1 << i for i in pages)) and 0 < bits < 1 << PAGES, 'overlay bitmap coverage')
    image = bytearray(seed)
    for i in range(BLOCKS):
        at = i*PAGE
        page = window[at:at+PAGE]
        if i not in writes:
            require(before[START+at:START+at+PAGE] == page, 'change without corresponding write')
        if i >= 2 and bits >> (i-2) & 1:
            image[at-2*PAGE:at-PAGE] = page
    require(apfs.superblocks(image)['uuid'] == apfs.superblocks(seed)['uuid'] and MARKER in image,
            'missing persisted marker or changed APFS identity')
    return {i for i in range(PAGES) if bits >> i & 1 and MARKER in image[i*PAGE:(i+1)*PAGE]}


def marker_transfer(interval, pages, update):
    # Scope to the actual file operation, not the earlier full-window hash or later unmount metadata.
    op = 'write' if update else 'read'
    ranges = [(int(lba, 16), int(n)) for n, lba in re.findall(
        rf'^pci_nvme_{op} .*? nlb (\d+) count \d+ lba (0x[\da-f]+)$', interval, re.MULTILINE)]
    require(pages and all(any(b <= FIRST+(p+2)*8 < b+n for b, n in ranges) for p in pages),
            'missing marker transfer through the actual store')
    require(update or 'pci_nvme_write' not in interval, 'reopen modified marker during readback')


def verify(case, cpu, symbols, observed, before, after, seed, marker_pages, *, el0=False, ticket=False, cold_loss=False):
    require(type(cold_loss) is bool and (not cold_loss or (el0 is True and case == 'bad-claim' and ticket is False
            and before[START:END] != bytes(WINDOW))), 'not a cold ticket-loss control')
    require(not ticket or el0 is True, 'ticket requires normal EL0 detach')
    rows = data.records(cpu, symbols, apfs.EVENT)
    state = data.records(cpu, symbols, EVENT)
    print(case, 'APFS', rows, 'store', state)
    bad, create = case == 'bad-claim', case == 'create'
    wanted = 0 if bad else 3 if create else 2
    expected = [(1, 0, 0, 0), (2, 144, 144, 1), (3, c2.MD_SIZE, SIZE, 1), (4, 1, 1, 1), (10, 1, 1, 0)]
    if not bad:
        expected += [(5, 1, 1, 0), (6, 0, 0, 1), (7, 1, 1, 1), (8, 0, int(create), 0), (9, 0, 0, wanted),
                     (11, 0, 0, 0), (12, 0, 0, 0)]
    require(rows == expected, 'APFS mount, marker, firmlink, or clean unmount')
    calls = [apfs.MOUNT, BEGIN, '_sp11_nvme_init', '_sp11_nvme_parse_gpt', FENCE, apfs.SEED, data.ATTACH, apfs.MODE,
             '_native_ufs_store_open', '_mount', '_vnode_setasfirmlink', '_vnode_setasfirmlink', '_unmount', STOP]
    watch = {symbols[s]: s for s in calls+['_sp11_nvme_probe_ecam', '_native_ufs_store_write_cached']}
    actual = [watch[x] for pc in re.findall(r'^ PC=(\w+)', cpu, re.MULTILINE) if (x := int(pc, 16)) in watch]
    require(actual == (calls[:4]+[STOP] if bad else calls), 'APFS or storage call path: '+str(actual[:24]))
    # Legacy control always detaches before searching for init. Only the separate
    # EL0 experiment keeps a qualified volume mounted for the init process.
    phase = ['_load_init_program', BEGIN]
    phase += (['_load_init_program_at_path', '_unmount', STOP] if el0 and not bad
              else [STOP, '_load_init_program_at_path'])
    require(apfs.RAM in observed and '_vfs_fsadd' in observed and data.REQUEST in observed and
            [name for name in observed if name in phase] == phase, 'unexpected init phase')
    early, interval = cpu.split(f' PC={symbols[BEGIN]:016x} ')
    interval, late = interval.rsplit(f' PC={symbols[EVENT]:016x} ', 1)
    ops = bus(case, early, interval, late, ticket=ticket)
    writes = [(lba, n) for code, lba, n in ops if code == 1]
    flushes = sum(code == 0 for code, _, _ in ops)
    require(state == [(1, 1 if create or cold_loss else 2, 15 if bad else 0, len(prefix_ops())),
                      (2, wanted, 0, sum(n//8 for _, n in writes)), (3, len(writes), flushes, 1)], 'store state vs bus')
    require([r[1:] for r in data.records(cpu, symbols, FENCE)] == [(7, 0, 1)]*(not bad) and
            [r[0] for r in data.records(cpu, symbols, '_native_ufs_store_open')] == [BLOCKS]*(not bad), 'write fence scope')
    print('commands:', len(prefix_ops())+len(ops), 'writes:', len(writes), 'flushes:', flushes)
    if bad:
        require(before == after and not any(name in observed for name in (data.DIRECT, '_sp11_nvme_write',
                '_sp11_nvme_flush', *apfs.GUARD)), 'mismatched ADT store claim was not isolated')
        return marker_pages
    require(data.DIRECT in observed and [r[1:3] for r in data.records(cpu, symbols, '_sp11_nvme_write')] == writes and
            len(data.records(cpu, symbols, '_sp11_nvme_flush')) == flushes, 'controller call vs actual transfer')
    drive, = data.records(cpu, symbols, apfs.RAM)
    require([r[0] for r in data.records(cpu, symbols, data.ATTACH)] == [drive[0]] and
            all(r[0] == drive[0] and 0 < r[3] <= SIZE//512-r[2] for r in data.records(cpu, symbols, data.REQUEST)),
            'RamBlock identity or request bounds')
    segments = cpu.split(f' PC={symbols[apfs.EVENT]:016x} ')
    apfs.marker_io(segments[8], segments[9], symbols, update=create)
    saved = check_overlay(seed, before, after, ops)
    require(saved and (create or saved == marker_pages), 'persisted marker outside original committed pages')
    marker_transfer(segments[8], saved, create)
    if not create:
        require('pci_nvme_write' not in ''.join(segments[:11]), 'unexpected write before unmount on reopen')
    print('persisted marker pages', len(saved))
    return saved


def execute(out, case, medium, before, marker_pages, *, replay=False, single=False):
    prefix = ('commit-single-' if single else 'commit-')+case
    stamp, console, trace, snapshot = (ROOT/'build'/(prefix+x) for x in ('.json', '-console.log', '-trace.log', '.zlib'))
    digest = data.digest(before[START:END])
    claim = bytes([digest[0]^1])+digest[1:] if case == 'bad-claim' else digest
    with tempfile.TemporaryDirectory(prefix='denali-commit-') as w:
        tmp = Path(w).resolve()
        report = c2.stage(tmp, out, True, commit=(case, claim))
        require(report['profile'] == PROFILE and report['adt_keys'] == ['RAMDisk', 'TrustCache'] and
                report['branches'] == 0 and report['store_claim'] == claim.hex(), 'unexpected store inputs')
        symbols = c2.addresses(out/PROFILE/'mach.development.bcm2837', report['text_delta'], POINTS)
        if replay:
            log, cpu = console.read_text(), trace.read_text()
            raw = zlib.decompressobj()
            after = raw.decompress(snapshot.read_bytes(), (64 << 20)+1)
            require(raw.eof and not raw.unused_data and len(after) == 64 << 20, 'unexpected synthetic snapshot')
        else:
            require(type(medium) is c2.DataMedium and medium.snapshot() == before, 'different file before boot')
            log, cpu = c2.trace(tmp, symbols, True, prefix, 'cortex-a710', data_medium=medium)
            after = medium.snapshot()
            snapshot.write_bytes(zlib.compress(after, 1))
        adt = (tmp/'synthetic/EFI/UniXNU/Payloads/kernel.macho.adt').read_bytes()
        provenance = {'staged': report, 'console': sha(console), 'trace': sha(trace), 'normalized_adt': hash_bytes(normalized_adt(adt)),
                      'input': hash_bytes(before), 'output': hash_bytes(after)}
        if replay:
            require(json.loads(stamp.read_text()) == provenance, 'persistent APFS replay drift')
        cpu = block.unique_entries(cpu)
        observed = c2.verify(log, cpu, report, symbols)
        pages = verify(case, cpu, symbols, observed, before, after, inputs(out), marker_pages)
        c2.check_runtime(cpu, out/(PROFILE+'-fileset')/'kernel.macho', report, symbols, observed, 'hfs')
        if not replay:
            stamp.write_text(json.dumps(provenance, indent=2)+'\n')
        return after, pages


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('workspace', type=Path)
    parser.add_argument('--build', action='store_true')
    parser.add_argument('--create-only', action='store_true')
    parser.add_argument('--record', action='store_true')
    parser.add_argument('--replay', action='store_true')
    args = parser.parse_args()
    require(not (args.replay and (args.create_only or args.build or args.record)) and not (args.create_only and args.record),
            'record only a complete fresh run')
    out = args.workspace.resolve(strict=True)/'out'
    apfs.storage_inputs(out)
    apfs.audit(out)
    if args.build:
        build(out)
    summary = audit(out)
    if args.build and not (args.record or args.create_only):
        return
    before, pages = fresh(), set()
    if args.replay:
        for case in CASES:
            before, pages = execute(out, case, None, before, pages, replay=True)
    else:
        with c2.DataMedium(before) as medium:
            for case in CASES:
                before, pages = execute(out, case, medium, before, pages, single=args.create_only)
                if args.create_only:
                    return
    summary.update(profile=PROFILE, fileset=sha(out/(PROFILE+'-fileset')/'kernel.macho'),
                   same_inode_boots=CASES, store_lbas=[FIRST, END//512], pages=PAGES, readback_marker=MARKER.decode().strip(),
                   create={'state': 3, 'marker_updated': True, 'fsync': True, 'firmlink': True, 'unmounted': True, 'flushes': 3},
                   bad_claim={'store_identity_reads': len(prefix_ops()), 'fenced': False, 'writes': 0, 'unchanged': True},
                   reopen={'state': 2, 'marker_updated': False, 'overlay_marker_read': True, 'firmlink': True,
                           'unmounted': True, 'flushes': 1},
                   scope='TCG synthetic APFS, real RamBlock, FUA QEMU NVMe, clean unmount. No physical durability or userspace.')
    content = json.dumps(summary, sort_keys=True, indent=2)+'\n'
    evidence = ROOT/'evidence/commit-tcg.json'
    if args.record:
        evidence.write_text(content)
    require(evidence.read_text() == content, 'commit evidence drift')
    print('PASS: same temporary inode across APFS update, bad-claim refusal and APFS reopen')


if __name__ == '__main__':
    main()
