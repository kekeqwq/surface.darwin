"""Diskless TCG only: real APFS scratch volume, IOMedia selection and a disposable md0. No host device inputs."""
import argparse
import hashlib
import importlib.util
import json
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

import block
import bootstrap
import c2
import collection
import data
import runtime
from adt import normalized_adt
from objects import load_target
from r0 import CORE, require, sha
from sources import ROOT, check

from probe import run

PROFILE = 'virt-apfs'
CASES = ('match', 'foreign')
PAGE = 4096
SIZE = 32 << 20
FOREIGN = '4FE51D6E-4907-4744-91B4-36B6EA2BB3B7'
START = '_denali_apfs_start'
EVENT = '_denali_apfs_event'
MOUNT = '_denali_apfs_mount'
SEED = '_native_ram_block_volume_seed'
RAM = '__ZN14NativeRamBlock5startEP9IOService'
MODE = '_native_ufs_store_mode'
GUARD = tuple('_native_ufs_store_'+name for name in ('gpt_check', 'open', 'read', 'write', 'write_cached', 'sync'))
PROBES = ('virt_apfs.cpp', 'apfs_mount.c', 'apfs_nostore.cpp')
POINTS = (START, EVENT, MOUNT, SEED, RAM, '_native_apfs_probe_checkpoint', '_vfsinit', data.ATTACH, data.REQUEST,
          '_vfs_fsadd', '_mount', '_vn_rdwr', '_vnode_setasfirmlink', '_VNOP_FSYNC', '_denali_apfs_published', MODE, *GUARD)


def hash_bytes(raw):
    return hashlib.sha256(raw).hexdigest()


def checksum(page):
    lo = hi = 0
    for word, in struct.iter_unpack('<I', page[8:]):
        lo += word
        hi += lo
    mod = 0xffffffff
    first = mod - (lo+hi) % mod
    return struct.pack('<II', first, mod - (lo+first) % mod)


def superblocks(raw):
    return synthetic_superblocks(raw, SIZE)


def synthetic_superblocks(raw, expected_size):
    """Inspect every NXSB/APSB candidate in a small, single-volume, freshly created test image."""
    require(expected_size in (SIZE, 40 << 20) and len(raw) == expected_size and raw[32:36] == b'NXSB',
            'APFS container size/header')
    containers, volumes = [], []
    for pos in range(0, expected_size, PAGE):
        tag = raw[pos+32:pos+36]
        if tag not in (b'NXSB', b'APSB'):
            continue
        page = raw[pos:pos+PAGE]
        require(page[:8] == checksum(page), 'APFS superblock checksum')
        if tag == b'NXSB':
            require(struct.unpack_from('<IQ', page, 36) == (PAGE, expected_size//PAGE), 'APFS block geometry')
            containers.append(bytes(page[72:88]))
        else:
            volumes.append(bytes(page[240:256]))
    require(len(set(containers)) == len(set(volumes)) == 1 and len({containers[0], volumes[0], bytes(16),
            uuid.UUID(FOREIGN).bytes}) == 4, 'one nonzero APFS volume distinct from container and foreign selector')
    return {'containers': len(containers), 'volumes': len(volumes), 'uuid': str(uuid.UUID(bytes=volumes[0])).upper()}


def loader():
    spec = importlib.util.spec_from_file_location('packed_ramdisk', check('DarwinBoot')/'Test/packed_ramdisk.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def unpack(blob):
    """Independent sparse reconstruction, requiring maximal nonzero, disjoint page runs."""
    require(32 <= len(blob) <= 4 << 20, 'test seed bounds')
    magic, version, page, size, runs = struct.unpack_from('<8sIIQQ', blob)
    cursor = 32+16*runs
    require((magic, version, page, size) == (b'DBRDISK1', 1, PAGE, SIZE) and 0 < runs <= SIZE//PAGE and
            cursor <= len(blob), 'test seed layout')
    raw = bytearray(SIZE)
    end = -1
    for index in range(runs):
        pos, length = struct.unpack_from('<QQ', blob, 32+16*index)
        require(pos > end and not (pos | length) % PAGE and 0 < length <= min(SIZE-pos, len(blob)-cursor),
                'test seed extent')
        require(all(blob[i:i+PAGE] != bytes(PAGE) for i in range(cursor, cursor+length, PAGE)), 'explicit zero page')
        raw[pos:pos+length] = blob[cursor:cursor+length]
        cursor += length
        end = pos+length
    require(cursor == len(blob), 'trailing test seed bytes')
    return bytes(raw)


def fixture(dest):
    # No CLI device, mountpoint or input path. Retain only local test bytes and hashes for replays.
    with tempfile.TemporaryDirectory(prefix='denali-memvol-') as w:
        tmp = Path(w).resolve()
        (tmp/'root/System/Volumes/Data').mkdir(parents=True)
        (tmp/'root/private').mkdir()
        root = c2.fixture(tmp, 'hfs')
        (tmp/'data/private').mkdir(parents=True)
        (tmp/'data/private/denali-fixture').write_bytes(b'Denali-Memory-1\n')
        subprocess.run(['/usr/bin/hdiutil', 'create', '-fs', 'APFS', '-volname', 'TCGData', '-srcfolder', 'data',
                        '-size', '32m', '-layout', 'NONE', '-format', 'UDTO', 'data.cdr'], cwd=tmp, check=True, timeout=60)
        raw = (tmp/'data.cdr').read_bytes()
        identity = superblocks(raw)
        seed = tmp/'seed.bin'
        report = loader().pack(tmp/'data.cdr', seed)
        encoded = seed.read_bytes()
        require(unpack(encoded) == raw and report['packed'] and report['bytes'] == SIZE and
                report['sha256'] == hash_bytes(raw) and report['encoded_sha256'] == hash_bytes(encoded),
                'APFS packed data differs from original')
        (dest/'md0.hfs').write_bytes(root)
        (dest/'seed.bin').write_bytes(encoded)
        metadata = {**identity, **report, 'root_sha256': hash_bytes(root)}
        (dest/'fixture.json').write_text(json.dumps(metadata, indent=2)+'\n')
        print('fixture:', len(encoded), 'packed bytes;', identity['volumes'], 'volume superblocks, one UUID')


def envelope(dest):
    root = (dest/'md0.hfs').read_bytes()
    require(len(root) == c2.MD_SIZE and root[1024:1028] == root[-1024:-1020] == b'H+\x00\x04' and
            struct.unpack_from('>II', root, 1064) == (PAGE, c2.MD_SIZE//PAGE), 'md0 fixture size or format')
    encoded = (dest/'seed.bin').read_bytes()
    raw = unpack(encoded)
    report = {**superblocks(raw), 'bytes': SIZE, 'sha256': hash_bytes(raw), 'encoded_bytes': len(encoded),
              'encoded_sha256': hash_bytes(encoded), 'packed': True, 'root_sha256': hash_bytes(root)}
    require(report == json.loads((dest/'fixture.json').read_text()), 'scratch fixture input drift')
    return root + encoded + bytes(-len(encoded) % PAGE)


def header(dest):
    raw = envelope(dest)
    meta = json.loads((dest/'fixture.json').read_text())
    def field(name, digest):
        return 'static const uint8_t '+name+'[32] = {'+','.join(map(str, bytes.fromhex(digest)))+'};\n'
    return (f'static const char volume_uuid[2][37] = {{"{meta["uuid"]}", "{FOREIGN}"}};\n' +
            field('seed_hash', meta['sha256']) + '#ifdef __cplusplus\n' + field('fixture_hash', hash_bytes(raw)) +
            f'static const uint64_t encoded_size = {meta["encoded_bytes"]};\n#endif\n')


def substitute(text, old, new):
    require(text.count(old) == 1 and new != old, 'scratch hook mismatch: '+old)
    return text.replace(old, new)


def sources(out, *, commit=False):
    dest = out/PROFILE
    tree = out/'tree/.cache/xnu-work/bsd/kern'
    bsd = (tree/'bsd_init.c').read_text()
    kern = (tree/'kern_exec.c').read_text()
    require(bsd.index('\tvfsinit();') < bsd.index('\tnative_apfs_load_probe();') < bsd.index('bsd_autoconf();') and
            '#error Scratch Data mounting requires the authenticated original OS startup path' in kern and
            'error = mount(p, &request, &result);' in kern, 'original APFS startup gates changed')
    bsd = substitute(bsd, '\tnative_apfs_load_probe();',
                     '\tnative_apfs_load_probe();\n\textern void denali_apfs_start(void);\n\tdenali_apfs_start();')
    kern = substitute(kern, 'void\nload_init_program(proc_t p)\n{',
                      '#include "apfs_mount.c"\nvoid\nload_init_program(proc_t p)\n{')
    site = '\tuser_addr_t init_envp = USER_ADDR_NULL;\n'
    kern = substitute(kern, site, site+'\tdenali_apfs_mount(p, (user_addr_t)scratch_addr);\n'+
                      ('\tdenali_commit_stop();\n' if commit else ''))
    original = (check('sheng')/'package/SourceStorage.cpp').read_text()
    fn = original[original.index('static void start_data_disk('):original.index('extern "C" void native_source_storage_start(')]
    require('disk->start(provider)' in fn and 'native_ufs' not in fn and fn.count('static void') == 1, 'start_data_disk')
    return {'bsd_init.c': bsd, 'kern_exec.c': kern, 'apfs_fixture.h': header(dest), 'start_data_disk.inc': fn}


def storage_inputs(out):
    for name in runtime.INPUTS:
        check(name)
    baseline = json.loads((ROOT/'evidence/storage-runtime.json').read_text())['archive']
    require(runtime.audit(out/'storage-runtime', baseline['reference_anchor_sha256']) == baseline, 'storage input drift')


def bsd_commands(out, dest, common):
    base = out/'tree'/bootstrap.OBJ
    for name in ('bsd_init', 'kern_exec'):
        obj = base/f'bsd/DEVELOPMENT/{name}.o'
        recipe = json.loads(obj.with_suffix('.o.json').read_text().strip().rstrip(','))
        cmd = recipe['arguments'].copy()
        original = Path(recipe['file'])
        flags = ({'XNU_SHENG_PMGR=1', 'XNU_OWNER_ROOT_AUDIT=0', 'XNU_OWNER_ROOT_TRUST=0'} if name == 'bsd_init' else
                 {'XNU_OWNER_BOOT_MANIFEST=0', 'XNU_OWNER_CACHE_MOUNT=0', 'XNU_OWNER_DATA_MOUNT=0',
                  'XNU_NATIVE_RAM_BLOCK=0', 'XNU_OWNER_CRYPTEX_FILES=0', 'XNU_OWNER_UNION_SYSTEMOS=0'})
        require(Path(recipe['directory'])/recipe['output'] == obj and cmd[cmd.index('-o')+1] == recipe['output'] and
                cmd.count(recipe['file']) == 1 and all(cmd.count(s) == 1 for s in flags | {'XNU_TARGET_OS_OSX'}) and
                not set(cmd).intersection(('-MD', '-MJ', '-MMD', '-MF')) and
                original.resolve() == out/'tree/.cache/xnu-work/bsd/kern'/f'{name}.c', 'BSD compile record: '+name)
        if name == 'bsd_init':
            cmd[cmd.index('XNU_SHENG_PMGR=1')] = 'XNU_SHENG_PMGR=0'
        cmd[cmd.index(recipe['file'])] = str(dest/original.name)
        cmd[cmd.index('-o')+1] = str(dest/obj.name)
        yield cmd+common+['-iquote', str(original.parent)], recipe['directory']


def commands(out, *, commit=False):
    dest, work = out/('virt-commit' if commit else PROFILE), out/'storage-runtime'
    base = out/'tree'/bootstrap.OBJ
    common = ['-DDENALI_TCG_APFS=1', '-iquote', str(dest), '-iquote', str(ROOT/'probe')]
    if commit:
        common.append('-DDENALI_TCG_COMMIT=1')
    yield from bsd_commands(out, dest, common)
    src = work/'build/sheng-source-storage'
    iokit = base/'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'
    cwd = json.loads(iokit.read_text().strip().rstrip(','))['directory']
    cmd = json.loads((src/'SourceStorage.command.json').read_text())
    for old, new in [(work/'build/sp11-nvme-storage-sources/SourceStorage.cpp', ROOT/'probe/virt_apfs.cpp'),
                     (src/'SourceStorage.o', dest/'virt_apfs.o'), (src/'SourceStorage.d', dest/'virt_apfs.d')]:
        require(cmd.count(str(old)) == 1, 'probe compiler input '+old.name)
        cmd[cmd.index(str(old))] = str(new)
    yield cmd+common, cwd
    guard = cmd.copy()
    adapter = 'virt_commit' if commit else 'apfs_nostore'
    for old, new in [(ROOT/'probe/virt_apfs.cpp', ROOT/f'probe/{adapter}.cpp'),
                     (dest/'virt_apfs.o', dest/f'{adapter}.o'), (dest/'virt_apfs.d', dest/f'{adapter}.d')]:
        guard[guard.index(str(old))] = str(new)
    if commit:
        from r0 import SP
        guard.extend(['-I', str(SP/'include'), '-I', str(SP/'drivers/nvme')])
    yield guard+common, cwd


def members(out):
    src = out/'storage-runtime/build/sheng-source-storage'
    return [src/'IOBlockStorageDevice.late.o', src/'NativeRamBlock.late.o', out/PROFILE/'virt_apfs.o',
            out/PROFILE/'apfs_nostore.o']


def compile_units(out, *, commit=False):
    dest = out/('virt-commit' if commit else PROFILE)
    return compile_probe(out, dest, sources(out, commit=commit), commands(out, commit=commit))


def compile_probe(out, dest, generated, recipes, *, bsd_members=('bsd_init.o', 'kern_exec.o')):
    for name, text in generated.items():
        (dest/name).write_text(text)
    target = load_target()
    for cmd, cwd in recipes:
        obj = Path(cmd[cmd.index('-o')+1])
        require(cmd.count('-o') == 1 and obj.parent == dest, 'scratch object isolation')
        (dest/(obj.name+'.argv.json')).write_text(json.dumps(cmd, indent=2))
        result = subprocess.run(cmd, cwd=cwd, timeout=120, capture_output=True, check=False)
        log = dest/(obj.name+'.log')
        log.write_bytes(result.stdout+result.stderr)
        require(not result.returncode, log.read_text()[-4800:])
        target.check_object(obj.read_bytes(), obj.name)
    base = out/'tree'/bootstrap.OBJ
    files = [Path(x) for x in (base/'link.filelist').read_text().splitlines()]
    subs = {base/'bsd/DEVELOPMENT'/n: dest/n for n in bsd_members}
    (dest/'link.filelist').write_text(''.join(f'{subs.get(p,p)}\n' for p in files))
    return files


def build(out):
    tree, dest = out/'tree', out/PROFILE
    require(shutil.disk_usage(out).free > 10*2**30, 'less than 10 GiB free; stop')
    dest.mkdir(exist_ok=True)
    storage_inputs(out)
    if not (dest/'fixture.json').exists():
        fixture(dest)
    files = compile_units(out)
    archive = dest/'libDenaliVirtApfs.a'
    archive.unlink(missing_ok=True)
    env = dict(runtime.environment(), ZERO_AR_DATE='1')
    # Reproduce the unsupported missing-weak case before adding the explicit no-media test monitor.
    units = members(out)
    subprocess.run(['xcrun', 'ar', 'rcs', archive, *units[:-1]], env=env, check=True, timeout=60)
    kernel = dest/'mach.development.bcm2837'
    cmd = bootstrap.link_argv(tree, files, kernel, PROFILE)
    with (dest/'absent-weak.log').open('w') as log:
        failed = subprocess.run(cmd, cwd=tree, env=env, timeout=180, check=False, stdout=log, stderr=subprocess.STDOUT)
    require(failed.returncode and missing_store(dest), 'unexpected absent-store link result')
    subprocess.run(['xcrun', 'ar', 'rcs', archive, units[-1]], env=env, check=True, timeout=60)
    (dest/'link.argv.json').write_text(json.dumps(cmd, indent=2))
    with (dest/'link.log').open('w') as log:
        result = subprocess.run(cmd, cwd=tree, env=env, timeout=180, check=False, stdout=log, stderr=subprocess.STDOUT)
    require(not result.returncode, (dest/'link.log').read_text()[-3200:])
    seal = tree/'scripts/seal-source-crypto-kernel.py'
    require(sha(seal) == sha(CORE/'scripts'/seal.name), 'kernel sealer drift')
    subprocess.run([sys.executable, '-B', seal, kernel], cwd=tree, env=env, check=True, timeout=120)
    report = bootstrap.verify_kernel(kernel, PROFILE)
    report.update(archive=sha(archive), probe={name: sha(ROOT/'probe'/name) for name in PROBES})
    (dest/'verified.json').write_text(json.dumps(report, indent=2)+'\n')
    print('linked', report['sha256'])
    collection.build(out, PROFILE, *collection.inputs(False))


def missing_store(dest):
    log = (dest/'absent-weak.log').read_text()
    return ('Undefined symbols for architecture arm64e.kernel:' in log and
            sorted(re.findall(r'^  "(.*?)", referenced from:', log, re.MULTILINE)) == sorted([MODE, *GUARD]))


def audit(out):
    tree, dest = out/'tree', out/PROFILE
    kernel = dest/'mach.development.bcm2837'
    archive = dest/'libDenaliVirtApfs.a'
    report = bootstrap.verify_kernel(kernel, PROFILE)
    report.update(archive=sha(archive), probe={name: sha(ROOT/'probe'/name) for name in PROBES})
    require(missing_store(dest) and bootstrap.defined_symbols(dest/'apfs_nostore.o') == {MODE, *GUARD} and
            json.loads((dest/'verified.json').read_text()) == report, 'APFS build provenance')
    link_map = kernel.with_suffix('.map').read_bytes().decode(errors='replace')
    index, = re.findall(r'^\[\s*(\d+)\] .*libDenaliVirtApfs\.a\(apfs_nostore\.o\)$', link_map, re.MULTILINE)
    require(set(re.findall(rf'\[\s*{index}\] (_native_ufs_\w+)$', link_map, re.MULTILINE)) == {MODE, *GUARD},
            'store calls must resolve to the no-media monitor')
    for name, text in sources(out).items():
        require((dest/name).read_text() == text, 'scratch sources: '+name)
    for cmd, _ in commands(out):
        obj = Path(cmd[cmd.index('-o')+1])
        require(json.loads((dest/(obj.name+'.argv.json')).read_text()) == cmd, 'scratch recipe: '+obj.name)
    names = [s for s in run('xcrun', 'ar', 't', archive).splitlines() if s.endswith('.o')]
    require(names == [p.name for p in members(out)] and all(
        subprocess.check_output(['xcrun', 'ar', 'p', archive, p.name], timeout=30) == p.read_bytes() for p in members(out)),
        'scratch archive members')
    files = [Path(x) for x in (tree/bootstrap.OBJ/'link.filelist').read_text().splitlines()]
    require(bootstrap.link_argv(tree, files, kernel, PROFILE) == json.loads((dest/'link.argv.json').read_text()),
            'scratch link command')
    fixture_meta = json.loads((dest/'fixture.json').read_text())
    fixture_meta.pop('uuid')
    return {'kernel': report['sha256'], 'archive': report['archive'], 'members': names, 'probe': report['probe'],
            'fixture': fixture_meta, 'derived': {name: sha(dest/name) for name in sources(out)}}


def verify_trace(case, cpu, observed, symbols, *, userspace=False):
    cpu = block.unique_entries(cpu)
    rows = data.records(cpu, symbols, EVENT)
    print(case, 'events:', rows)
    expected = ['_vfsinit', '_native_apfs_probe_checkpoint', START, RAM, '_IOKitBSDInit', '_IOFindBSDRoot',
                '_mdevadd', '_IOSecureBSDRoot', '_devfs_kernel_mount', '_load_init_program', MOUNT,
                '_denali_apfs_published', SEED]
    if case == 'match':
        expected += [data.ATTACH, MODE, '_mount', '_vnode_setasfirmlink']
    expected += ['_load_init_program_at_path']
    if userspace:
        require(not set(observed).intersection(('_panic', '_panic_with_options', '_panic_trap_to_debugger')),
                'panic during volatile userspace trial')
    else:
        expected.append('_panic')
    require([p for p in observed if p in expected] == expected and data.REQUEST in observed and
            '_vfs_fsadd' in observed and observed.index('_vfs_fsadd') < observed.index(SEED), 'APFS init call path')
    drive, = data.records(cpu, symbols, RAM)
    require(drive[0] and all(v[0] == drive[0] and 0 < v[3] <= SIZE//512-v[2] for v in data.records(cpu, symbols, data.REQUEST))
            and [r[0] for r in data.records(cpu, symbols, data.ATTACH)] == [drive[0]]*(case == 'match'),
            'APFS requests and selection must name the same RamBlock')
    pc = {symbols[p]: p for p in [EVENT, SEED, data.ATTACH, MODE, *GUARD, '_mount', '_vnode_setasfirmlink', MOUNT]}
    calls = [pc[n] for x in re.findall(r'^ PC=(\w+)', cpu, re.MULTILINE) if (n := int(x, 16)) in pc]
    if case == 'match':
        markers = cpu.split(f' PC={symbols[EVENT]:016x} ')
        require(len(markers) == 11, 'APFS probe boundaries')
        marker_io(markers[8], markers[9], symbols, update=True)
    return validate(case, calls, rows)


def marker_io(update_interval, readback_interval, symbols, update):
    before = data.records(update_interval, symbols, '_vn_rdwr')
    after = data.records(readback_interval, symbols, '_vn_rdwr')
    length = len(b'Denali-Memory-1\n')
    require([(rw, size) for rw, vp, ptr, size in before] == [(0, length)]+[(1, length)]*update and
            [(rw, size) for rw, vp, ptr, size in after] == [(0, length)] and all(vp and ptr for _, vp, ptr, _ in before+after),
            'APFS marker file read or write')
    if update:
        fsyncs = data.records(update_interval, symbols, '_VNOP_FSYNC')
        after_write = update_interval.rsplit(f' PC={symbols["_vn_rdwr"]:016x} ', 1)[-1]
        require(before[0][1] == before[1][1] and fsyncs and any(row[0] == before[1][1] for row in
                data.records(after_write, symbols, '_VNOP_FSYNC')), 'updated file fsync')


def validate(case, calls, rows):
    require(case in CASES, 'scratch case')
    expected = [(1, 0, 0, 0), (2, 144, 144, CASES.index(case)+1), (3, c2.MD_SIZE, SIZE, 1), (4, 1, 1, 1),
                (10, 1, 1, 0)]
    order = [EVENT]*3+[MOUNT, EVENT, EVENT, SEED]
    if case == 'match':
        expected += [(5, 1, 1, 0), (6, 0, 0, 1), (7, 1, 1, 1), (8, 0, 1, 0), (9, 0, 0, 0)]
        order += [data.ATTACH, MODE, EVENT, '_mount', EVENT, EVENT, EVENT, '_vnode_setasfirmlink', EVENT]
    else:
        expected += [(5, 0, 0, 1)]
        order += [EVENT]
    require(rows == expected and calls == order, 'APFS volume/mount outcome or call count: '+str(calls[:25]))
    return {'case': case, 'events': rows, 'published': True, 'volume_uuid_match': case == 'match',
            'mounted_writable': case == 'match', 'fsync_and_firmlink_readback': case == 'match'}


def exercise(out, case, *, replay=False, single=False):
    prefix = ('apfs-single-' if single else 'apfs-')+case
    stamp, console, trace = (ROOT/'build'/(prefix+x) for x in ('.json', '-console.log', '-trace.log'))
    with tempfile.TemporaryDirectory(prefix='denali-scratch-') as w:
        tmp = Path(w).resolve()
        report = c2.stage(tmp, out, True, apfs_case=case)
        require(report['profile'] == PROFILE and report['adt_keys'] == ['RAMDisk', 'TrustCache'] and
                report['branches'] == 0, 'unexpected APFS inputs')
        symbols = c2.addresses(out/PROFILE/'mach.development.bcm2837', report['text_delta'], POINTS)
        if replay:
            log, cpu = console.read_text(), trace.read_text()
        else:
            log, cpu = c2.trace(tmp, symbols, True, prefix, 'cortex-a710')
        adt = (tmp/'synthetic/EFI/UniXNU/Payloads/kernel.macho.adt').read_bytes()
        inputs = {'staged': report, 'console': sha(console), 'trace': sha(trace), 'normalized_adt': hash_bytes(normalized_adt(adt))}
        cpu = block.unique_entries(cpu)
        observed = c2.verify(log, cpu, report, symbols)
        result = verify_trace(case, cpu, observed, symbols)
        result.update(c2.check_runtime(cpu, out/(PROFILE+'-fileset')/'kernel.macho', report, symbols, observed, 'hfs'))
        if replay:
            require(json.loads(stamp.read_text()) == inputs, 'scratch trajectory provenance')
        else:
            stamp.write_text(json.dumps(inputs, indent=2)+'\n')
        print('verified', result)
        return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('workspace', type=Path)
    parser.add_argument('--build', action='store_true')
    parser.add_argument('--case', choices=CASES)
    parser.add_argument('--record', action='store_true')
    parser.add_argument('--replay', action='store_true')
    args = parser.parse_args()
    require(not (args.replay and (args.case or args.build or args.record)) and not (args.case and args.record),
            'record only a complete fresh experiment')
    out = args.workspace.resolve(strict=True)/'out'
    if args.build:
        build(out)
    else:
        storage_inputs(out)
    summary = audit(out)
    if args.case:
        exercise(out, args.case, single=True)
    elif not args.build or args.record:
        summary.update(profile=PROFILE, fileset=sha(out/(PROFILE+'-fileset')/'kernel.macho'),
                       cases=[exercise(out, key, replay=args.replay) for key in CASES],
                       scope='TCG HFS+ md0 and volatile APFS only; no owner authorization, persistence, NVMe or userspace')
        content = json.dumps(summary, sort_keys=True, indent=2)+'\n'
        evidence = ROOT/'evidence/apfs-tcg.json'
        if args.record:
            evidence.write_text(content)
        require(evidence.read_text() == content, 'APFS evidence drift')
        print('PASS: TCG APFS volume select, mount, file update, /private firmlink and UUID refusal; volatile only')
