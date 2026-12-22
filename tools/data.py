"""Disposable QEMU-only NativeRamBlock persistence experiment. No device/path argument for the medium."""
import argparse
import hashlib
import json
import re
import struct
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path

import block
import bootstrap
import c2
import nvme
import runtime
from objects import load_target
from persist import PAGE, packed
from r0 import SP, require, sha
from sources import ROOT, check

from probe import run

PROFILE = 'virt-data'
CASES = ('create', 'reopen', 'foreign', 'bad-backup', 'sync-error', 'recover')
FIRST = 32768
SECTORS = 131072
SIZE = 66 * PAGE
START = FIRST * 512
HOOK = '_denali_data_start'
EVENT = '_denali_data_event'
ATTACH = '__ZN14NativeRamBlock11attachStoreEv'
REQUEST = '__ZN14NativeRamBlock16doAsyncReadWriteEP18IOMemoryDescriptoryyP19IOStorageAttributesP19IOStorageCompletion'
DIRECT = '__ZN14NativeRamBlock15directReadWriteEP18IOMemoryDescriptoryyPyS2_'
EXTRA = (HOOK, EVENT, ATTACH, REQUEST, DIRECT, '_vfsinit', '__ZN14NativeRamBlock5startEP9IOService',
         '_sp11_nvme_init', '_sp11_nvme_arm_write_fence', '_sp11_nvme_parse_gpt', '_sp11_nvme_probe_ecam',
         '_sp11_nvme_read', '_sp11_nvme_write', '_sp11_nvme_flush', '_native_ufs_store_open', '_native_ufs_store_sync')


def digest(data):
    return hashlib.sha256(data).digest()


def logical(foreign=False):
    raw = b'\x35'*PAGE + bytes(62*PAGE) + b'\x6c'*PAGE
    return raw[:-1] + bytes([raw[-1] ^ int(foreign)])


def overlay(interrupted=False):
    # Independent byte oracle for the entire 66-block store. Only changed pages have presence bits.
    seed = logical()
    header = struct.pack('<8sIIQ32sI', b'SHNGDATA', 1, 64, 64, digest(seed), 1)
    expected = bytearray(SIZE)
    expected[:64] = header + struct.pack('<I', zlib.crc32(header))
    struct.pack_into('<Q', expected, PAGE, 3 | 1 << 63)
    expected[2*PAGE:3*PAGE] = seed[:PAGE]
    expected[3*PAGE-512:3*PAGE+512] = b'\xa5'*1024
    expected[-PAGE:] = seed[-PAGE:]
    expected[-512:] = b'\xc3'*512
    if interrupted:
        expected[4*PAGE:5*PAGE] = b'\xb7'*PAGE  # FUA write, but its bitmap bit is still absent.
    return bytes(expected)


def tables(other=False):
    if str(ROOT / 'tests') not in sys.path:
        sys.path.insert(0, str(ROOT / 'tests'))
    from test_disk import Geometry, Part, guid, snapshot
    g = Geometry('C2DataOnly', 1, 512, SECTORS, guid(700))
    target = Part(7, guid(701), guid(703 if other else 702), FIRST, FIRST+SIZE//512-1, 'C2Data')
    media = snapshot(g, (target,))
    mbr = bytearray(512)
    struct.pack_into('<B3sB3sII', mbr, 446, 0, b'\x00\x02\x00', 0xee, b'\xff'*3, 1, SECTORS-1)
    mbr[-2:] = b'\x55\xaa'
    return bytes(mbr) + media.primary, media.backup


def fixture(window, other=False):
    require(window in (bytes(SIZE), overlay(), overlay(True)), 'unknown synthetic state')
    primary, backup = tables()
    if other:
        backup = tables(True)[1]  # Both CRCs valid but this backup identifies another target.
    image = bytearray(SECTORS*512)
    image[:len(primary)] = primary
    image[-len(backup):] = backup
    image[START-PAGE:START] = b'\xb2'*PAGE
    image[START:START+SIZE] = window
    image[START+SIZE:START+SIZE+PAGE] = b'\x2b'*PAGE
    return bytes(image)


def header_text():
    primary, backup = tables()
    fields = {'primary': primary, 'backup': backup, 'seed': logical(), 'foreign': logical(True), 'empty': bytes(SIZE),
              'committed': overlay(), 'interrupted': overlay(True)}
    return ''.join('static const uint8_t '+name+'_hash[32] = {'+','.join(map(str, digest(data)))+'};\n'
                   for name, data in fields.items())


def data_objects(out):
    work = out / 'storage-runtime'
    src = work / 'build/sheng-source-storage'
    dest = out / PROFILE
    for name in runtime.INPUTS:
        check(name)
    reference = json.loads((ROOT / 'evidence/storage-runtime.json').read_text())['archive']
    require(runtime.audit(work, reference['reference_anchor_sha256']) == reference, 'storage archive drift')
    stage = out / 'tree/build/sp11-stage2'
    core = stage / 'sp11_nvme_core.o'
    pinned = json.loads((ROOT / 'evidence/xnu.json').read_text())['build']['archives']['libSP11Nvme.a']
    require(sha(stage/'libSP11Nvme.a') == pinned['sha256'] and core.read_bytes() == subprocess.check_output(
        ['xcrun', 'ar', 'p', stage/'libSP11Nvme.a', core.name], timeout=30), 'board core member')
    # The synthetic seed has no APFS volume to match. Give the test access to attachStore without replacing its code.
    original = src / 'NativeRamBlock.late.o'
    ram = dest / original.name
    subprocess.run(['llvm-objcopy', '--globalize-symbol='+ATTACH, original, ram], check=True, timeout=30)
    require(bootstrap.defined_symbols(original) | {ATTACH} == bootstrap.defined_symbols(ram) and
            ATTACH not in bootstrap.defined_symbols(original) and
            run('xcrun', 'otool', '-t', original).splitlines()[1:] == run('xcrun', 'otool', '-t', ram).splitlines()[1:],
            'RamBlock executable code changed')
    (dest / 'data_fixture.h').write_text(header_text())
    record = out / 'tree' / bootstrap.OBJ / 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'
    cwd = json.loads(record.read_text().strip().rstrip(','))['directory']
    cmd = json.loads((src / 'SourceStorage.command.json').read_text())
    obj = dest / 'virt_data.o'
    for old, new in [(work / 'build/sp11-nvme-storage-sources/SourceStorage.cpp', ROOT / 'probe/virt_data.cpp'),
                     (src / 'SourceStorage.o', obj), (src / 'SourceStorage.d', obj.with_suffix('.d'))]:
        require(cmd.count(str(old)) == 1, 'build input '+old.name)
        cmd[cmd.index(str(old))] = str(new)
    cmd.extend(['-DDENALI_TCG_DATA=1', '-I', str(SP/'include'), '-I', str(SP/'drivers/nvme'), '-I', str(dest)])
    (dest / 'virt_data.argv.json').write_text(json.dumps(cmd, indent=2))
    result = subprocess.run(cmd, cwd=cwd, check=False, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
    (dest / 'virt_data.log').write_bytes(result.stdout)
    require(not result.returncode, result.stdout[-4500:].decode(errors='replace'))
    units = [src/'IOBlockStorageDevice.late.o', ram, core, obj]
    target = load_target()
    for unit in units:
        target.check_object(unit.read_bytes(), unit.name)
    return units


def records(cpu, symbols, name):
    return [tuple(int(x, 16) for x in m) for m in re.findall(
        rf'^ PC={symbols[name]:016x} X00=(\w+) X01=(\w+)\nX02=(\w+) X03=(\w+)', cpu, re.MULTILINE)]


def transactions(case):
    """Every expected NSID 1 command, including the C core's PRP/transfer-size splits."""
    require(case in CASES, 'unknown Data case')
    headers = [(2, 0, 34), (2, SECTORS-33, 33)]
    if case == 'bad-backup':
        return headers
    scan = [(2, i, 1) for i in range(1, 34)]
    window = [(2, FIRST, 256), (2, FIRST+256, 256), (2, FIRST+512, 16)]
    ops = headers + scan + window * (2 if case == 'recover' else 1) + headers + [(2, FIRST, 8)]
    flush = (0, 0, 0)
    if case == 'foreign':
        return ops + headers
    if case == 'create':
        ops += [(1, FIRST+8, 8), flush, (1, FIRST, 8), flush, *headers,
                (1, FIRST+16, 8), (1, FIRST+24, 8), (1, FIRST+520, 8), flush, (1, FIRST+8, 8), flush]
    else:
        ops += [(2, FIRST+8, 8), *headers]
    ops += [(2, FIRST+16, 16), (2, FIRST+520, 8)]
    if case == 'sync-error':
        ops.append((1, FIRST+32, 8))
    return ops


def bus_lines(ops):
    for i, (code, name) in enumerate([(6, 'IDENTIFY'), (6, 'IDENTIFY'), (5, 'CREATE_CQ'), (1, 'CREATE_SQ')], 1):
        yield f"pci_nvme_admin_cmd cid {i} sqid 0 opc {code:#x} opname 'NVME_ADM_CMD_{name}'"
    for i, (code, start, count) in enumerate(ops, 5):
        name = ('FLUSH', 'WRITE', 'READ')[code]
        yield f"pci_nvme_io_cmd cid {i} nsid 0x1 sqid 1 opc {code:#x} opname 'NVME_NVM_CMD_{name}'"
        if code:
            label = " opname 'NVME_NVM_CMD_WRITE'" if code == 1 else ''
            yield (f'pci_nvme_{name.lower()} cid {i}{label} nsid 1 nlb {count} count {count*512} lba {start:#x}')
        else:
            yield 'pci_nvme_flush_ns nsid 0x1'


def check_bus(case, early, interval, late):
    # Firmware may Identify and Read the disposable namespace. Neither firmware nor later discovery may mutate it.
    firmware = re.findall(r'^pci_nvme_io_cmd .*? opc 0x([0-9a-f]+) ', early, re.MULTILINE)
    require(len(firmware) == early.count('pci_nvme_io_cmd') and all(op == '2' for op in firmware) and
            'pci_nvme_write' not in early and 'pci_nvme_flush' not in early and 'pci_nvme_' not in late,
            'I/O outside the experiment')
    ops = transactions(case)
    rows = [s for s in interval.splitlines() if 'pci_nvme_' in s]
    require(rows == list(bus_lines(ops)), 'unaccounted NVMe command, completion order, or transfer range')
    return {'reads': sum(code == 2 for code, _, _ in ops), 'flushes': sum(not code for code, _, _ in ops),
            'write_lbas': [lba for code, lba, n in ops if code == 1]}


def checkpoints(case):
    create, error = case == 'create', case == 'sync-error'
    events = [(1, 144, 144, 0), (2, 262144, 8192, int(case == 'foreign'))]
    if case == 'bad-backup':
        return events + [(3, 2, 9, 2), (9, 0, 0, 1)]
    events += [(3, 1 if create else 3 if error else 2, 0, 41 if case == 'recover' else 38)]
    if case == 'foreign':
        return events + [(4, 7, 3, 0), (9, 0, 0, 1)]
    events += [(4, 3 if create else 2, int(create), 1), (5, 512, 1, 0xdf)]
    if create:
        events += [(5, 7, 2, 0xa5), (5, 511, 1, 0xc3)]
    events += [(5, 0, 24, 0), (5, 504, 8, 0)]
    if error:
        return events + [(5, 16, 8, 0xb7), (5, 24, 8, 0xd9), (6, 5, 1, 0), (7, 2, 1, 1), (9, 1, 0, 1)]
    if create:
        return events + [(6, 3, 1, 1), (7, 10, 0, 1), (9, 6, 4, 1)]
    return events + [(6, 2, 0, 0), (7, 0, 0, 1), (9, 0, 0, 1)]


def verify_trace(case, cpu, symbols, observed):
    cpu = block.unique_entries(cpu)
    events = records(cpu, symbols, EVENT)
    require(events == checkpoints(case), f'{case}: unexpected NativeRamBlock events: {events}')
    c2.check_runtime(cpu, None, None, symbols, observed, None)
    start = '__ZN14NativeRamBlock5startEP9IOService'
    steps = ['_vfsinit', HOOK, EVENT, start, '_sp11_nvme_init', '_sp11_nvme_read']
    if case != 'bad-backup':
        steps.extend(('_sp11_nvme_parse_gpt', '_sp11_nvme_arm_write_fence', ATTACH, '_native_ufs_store_open'))
    steps.extend(('_IOKitBSDInit', '_IOFindBSDRoot'))
    require([s for s in observed if s in steps] == steps and '_sp11_nvme_probe_ecam' not in observed,
            'Data driver order or physical ECAM probe')
    begin, end = [f' PC={symbols[name]:016x} ' for name in (HOOK, EVENT)]
    require(cpu.count(begin) == 1 and cpu.count(end) == len(events), 'Data scope markers')
    early, interval = cpu.split(begin)
    interval, late = interval.rsplit(end, 1)
    require(f" PC={symbols['_IOFindBSDRoot']:016x} " in late, 'early or missing root search')
    bus = check_bus(case, early, interval, late)

    def calls(name):
        return records(interval, symbols, name)

    opened = case != 'bad-backup'
    drive = calls(start)
    require(len(drive) == len(calls('_sp11_nvme_init')) == 1 and
            [r[1:] for r in calls('_sp11_nvme_arm_write_fence')] == [(7, 0, int(case in ('create', 'sync-error')))]*opened and
            [r[0] for r in calls(ATTACH)] == [drive[0][0]]*opened and
            [r[0] for r in calls('_native_ufs_store_open')] == [66]*opened, 'store claim')
    requests = [(b, n) for kind, b, n, _ in events if kind == 5]
    require([r[2:] for r in calls(REQUEST)] == requests and all(r[0] == drive[0][0] for r in calls(REQUEST)) and
            bool(calls(DIRECT)) == bool(requests), 'wrong Data disk or request sequence')
    # The chained TCG fast path may not emit every repeated function entry. Count actual commands at the bus.
    require([r[1:3] for r in calls('_sp11_nvme_write')] == [(b, 8) for b in bus['write_lbas']] and
            len(calls('_sp11_nvme_flush')) == bus['flushes'] and
            len(calls('_native_ufs_store_sync')) == bus['flushes'] + (case == 'sync-error'), 'write/sync disagreement')
    return {'case': case, 'io': bus, 'requests': len(requests), 'store_states': [a for k, a, _, _ in events if k in (4, 6)],
            'quiesced': True, 'root_search_only': True}


def execute(out, case, medium, *, replay=False, single=False, capture_dir=None):
    stage = out / PROFILE
    report = json.loads((stage / 'verified.json').read_text())
    require(report['probe_archive'] == sha(stage/'libDenaliVirtData.a') and
            report['probe_sources'] == {'virt_data.cpp': sha(ROOT/'probe/virt_data.cpp')} and
            (stage/'data_fixture.h').read_text() == header_text(), 'Data build drift')
    prefix = ('data-single-' if single else 'data-') + case
    if capture_dir is not None:
        require(not replay and capture_dir.parent == ROOT/'build' and capture_dir.resolve() == capture_dir,
                'fresh private capture directory required')
        prefix = capture_dir.name+'/'+prefix
    before = fixture(bytes(SIZE) if case == 'create' else overlay(case == 'recover'), case == 'bad-backup')
    after = fixture(overlay(case in ('sync-error', 'recover')), case == 'bad-backup')
    with tempfile.TemporaryDirectory() as work:
        tmp = Path(work).resolve()
        staged = c2.stage(tmp, out, True, store_case=case)
        require(report['sha256'] == staged['native_sha256'] and staged['adt_keys'] == ['PackedRAMDisk', 'TrustCache'],
                'unexpected Data boot')
        seed = packed()
        if case == 'foreign':
            seed = seed[:-1]+bytes([seed[-1]^1])
        require(staged['seed_sha256'] == digest(seed).hex(), 'wrong seed handoff')
        symbols = c2.addresses(stage/'mach.development.bcm2837', staged['text_delta'], EXTRA)
        stamp = ROOT / 'build' / (prefix+'.json')
        if replay:
            log, cpu = [(ROOT/'build'/(prefix+s)).read_text() for s in ('-console.log', '-trace.log')]
        else:
            require(medium.snapshot() == before, 'unexpected bytes before boot')
            log, cpu = c2.trace(tmp, symbols, False, prefix, 'cortex-a710', data_medium=medium)
            require(medium.snapshot() == after, 'unexpected bytes after boot, including guards, both GPTs and all slack')
        inputs = {'kernel': staged['sha256'], 'efi': staged['efi'], 'args': staged['args'], 'seed': staged['seed_sha256'],
                  'input': digest(before).hex(), 'output': digest(after).hex(), 'trace': digest(cpu.encode()).hex(),
                  'console': digest(log.encode()).hex()}
        if replay:
            require(json.loads(stamp.read_text()) == inputs, 'Data replay inputs or trace drift')
        observed = c2.verify(log, cpu, staged, symbols)
        summary = verify_trace(case, cpu, symbols, observed)
        summary.update(before=inputs['input'], after=inputs['output'], seed=inputs['seed'], kernel=inputs['kernel'])
        if not replay:
            stamp.write_text(json.dumps(inputs, indent=2)+'\n')
        print(case, summary['io'], 'states', summary['store_states'])
        return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('workspace', type=Path)
    parser.add_argument('--build', action='store_true')
    parser.add_argument('--case', choices=CASES)
    parser.add_argument('--replay', action='store_true', help='verify captured traces and digests only')
    parser.add_argument('--record', action='store_true')
    parser.add_argument('--fresh', action='store_true', help='rerun all cases in a private directory, preserve baseline')
    args = parser.parse_args()
    require(not (args.replay and (args.build or args.record or args.case)) and not (args.case and args.record),
            'record requires a fresh full run; replay is read-only')
    require(not args.fresh or not (args.replay or args.record or args.case or args.build),
            '--fresh requires the existing build and all cases')
    capture_dir = Path(tempfile.mkdtemp(prefix='data-fresh-', dir=ROOT/'build')).resolve() if args.fresh else None
    if capture_dir is not None:
        print(capture_dir, flush=True)
    out = args.workspace.resolve(strict=True) / 'out'
    if args.build:
        nvme.build(out, data_objects=data_objects)
        if not args.case and not args.record:
            return
    if args.case:
        initial = bytes(SIZE) if args.case == 'create' else overlay(args.case == 'recover')
        with c2.DataMedium(fixture(initial, args.case == 'bad-backup')) as medium:
            execute(out, args.case, medium, single=True)
        return
    if args.replay:
        results = [execute(out, case, None, replay=True) for case in CASES]
    else:
        # Five fresh QEMU processes use the same inode. Python never modifies it between processes.
        with c2.DataMedium(fixture(bytes(SIZE))) as main_disk, c2.DataMedium(fixture(overlay(), True)) as other:
            results = [execute(out, case, other if case == 'bad-backup' else main_disk,
                               capture_dir=capture_dir) for case in CASES]
    path = ROOT / 'evidence/data-tcg.json'
    summary = {'profile': PROFILE, 'cases': results, 'driver': sha(ROOT/'probe/virt_data.cpp'),
               'same_file_boots': [s for s in CASES if s != 'bad-backup'], 'write_bytes_per_command': PAGE,
               'synthetic_store_lbas': [FIRST, FIRST+SIZE//512], 'data_filesystem_mounted': False,
               'scope': 'QEMU TCG only; NativeRamBlock direct requests, SP11 C core, no physical NVMe or APFS selector'}
    content = json.dumps(summary, sort_keys=True, indent=2)+'\n'
    if args.record:
        path.write_text(content)
    if capture_dir is not None:
        (capture_dir/'result.json').write_text(content)
    require(path.read_text() == content, 'Data evidence drift')
    print('PASS: synthetic Data store only; no filesystem, physical device, or desktop')


if __name__ == '__main__':
    main()
