"""TCG-only read-only App window. No device path, store interface, system root or executable payload on md0."""
import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import apfs
import block
import bootstrap
import c2
import collection
import data
import runtime
import storage
import volumes
from adt import normalized_adt
from apfs import hash_bytes, substitute
from r0 import CORE, require, sha, toml
from sources import ROOT, check
from volumes import MIB, PAGE

from probe import run

PROFILE = 'virt-app'
CASES = ('cached', 'bad-table', 'wired')
SIZE = 52*MIB
TABLE = SIZE//128
START = '_denali_app_start'
EVENT = '_denali_app_event'
READ = '_denali_app_read'
MOUNT = '_denali_app_mount'
READY = '_denali_app_ready'
FINISH = '_denali_app_finish'
POLICY = '_native_source_root_policies_load'
SELECT = '_native_verified_block_volume_device'
BIND = '_native_verified_block_root_authorized'
DIGEST = '_native_verified_block_manifest_sha384'
AUTH = '_native_ufs_block_authenticates'
DEVICE = '__ZN14NativeUfsBlock5startEP9IOService'
CONFIG = '__ZN14NativeUfsBlock9configureEPKcyy'
REQUEST = '__ZN14NativeUfsBlock16doAsyncReadWriteEP18IOMemoryDescriptoryyP19IOStorageAttributesP19IOStorageCompletion'
CACHED = '__ZN14NativeUfsBlock20configureCachedTableEPKhy'
POINTS = (START, EVENT, READ, MOUNT, READY, FINISH, POLICY, SELECT, BIND, DIGEST, AUTH, DEVICE, CONFIG, REQUEST, CACHED,
          '_vfsinit', '_native_apfs_probe_checkpoint', '_vr_open_header', '_vr_open', '_vr_verify_block', '_mount',
          '_unmount', '_vn_rdwr', '_vfs_fsadd')
PROBES = ('virt_app.cpp', 'app_mount.c')
ARCHIVE = 'libDenaliVirtApp.a'
REUSE = (*block.REUSED, 'SourceRootBinding.o', 'RootAnchor.o')


def layout():
    ref = json.loads((ROOT/'evidence/volumes.json').read_text())
    require(ref['local_windows_verified'] == ['App'] and ref['missing'] == ['OS', 'SystemOS'], 'reference window selection')
    rows = ref['dry_run']['rows']
    image, table = dict(rows[2], offset=MIB), dict(rows[5], offset=MIB+SIZE)
    require((image['name'], table['name'], image['bytes'], table['bytes']) == ('App', 'App.vroot', SIZE, TABLE),
            'expected fixed App layout')
    return volumes.manifest([image, table], 54*MIB), ref['app']


def payloads(out, case):
    require(case in CASES, 'App case')
    page, record = layout()
    dest = out/PROFILE
    root = (dest/'md0.hfs').read_bytes()
    require(len(root) == c2.MD_SIZE and root[1024:1028] == root[-1024:-1020] == b'H+\0\4' and
            hash_bytes(root) == (dest/'md0.sha256').read_text().strip(), 'scratch HFS+ mismatch')
    source = volumes.APP
    require(not source.is_symlink() and source.is_file() and source.stat().st_size == SIZE, 'regular, pinned App only')
    image = source.read_bytes()
    bundle = (out/'storage-runtime/build/sheng-source-storage/root-policies.bin').read_bytes()
    head = (runtime.POLICIES/'App/manifest.header.bin').read_bytes()
    table = volumes.app_table(image, head, toml(collection.PROFILE))
    require(len(bundle) == 1712 and bundle[-544:] == head and hash_bytes(bundle) ==
            json.loads((ROOT/'evidence/storage-runtime.json').read_text())['archive']['header_bundle_sha256'] and
            table == (volumes.ARTIFACTS/'App.vroot').read_bytes() and hash_bytes(table) == record['table_sha256'] and
            hash_bytes(image) == record['sha256'] and hash_bytes(head+table) == record['full_policy_sha256'] and
            hashlib.sha384(head+table).hexdigest() == record['envelope_sha384'], 'image, header or external table drift')
    if case == 'bad-table':
        table = table[:-1]+bytes([table[-1]^1])
    return b''.join((root, page, bytes(MIB-PAGE), image, table, bytes(MIB-TABLE))), bundle


def sources(out):
    tree = out/'tree/.cache/xnu-work/bsd/kern'
    bsd, kern = (tree/'bsd_init.c').read_text(), (tree/'kern_exec.c').read_text()
    require('#error Scratch Data mounting requires the authenticated original OS startup path' in kern and
            'native_owner_macos_app_cryptex(proc_t p, user_addr_t scratch)' in kern and
            bsd.index('\tvfsinit();') < bsd.index('\tnative_apfs_load_probe();') < bsd.index('bsd_autoconf();'), 'init sites')
    bsd = substitute(bsd, '\tnative_apfs_load_probe();',
                     '\tnative_apfs_load_probe();\n\textern void denali_app_start(void);\n\tdenali_app_start();')
    kern = substitute(kern, 'void\nload_init_program(proc_t p)\n{',
                      '#include "app_mount.c"\nvoid\nload_init_program(proc_t p)\n{')
    marker = '\tuser_addr_t init_envp = USER_ADDR_NULL;\n'
    kern = substitute(kern, marker, marker+'\tdenali_app_mount(p, (user_addr_t)scratch_addr);\n\tdenali_app_finish();\n')
    includes, cls = window_sources(out)
    page, record = layout()
    identity = toml(collection.PROFILE)['root']['app_volume_uuid']
    def field(name, hex_digest):
        raw = bytes.fromhex(hex_digest)
        return f'static const uint8_t {name}[{len(raw)}] = {{'+','.join(map(str, raw))+'};\n'
    header = (f'#define APP_UUID "{identity}"\n#define APP_OTHER "{apfs.FOREIGN}"\n#ifdef __cplusplus\n'+
              field('app_md_hash', sha(out/PROFILE/'md0.hfs'))+field('app_layout_hash', hash_bytes(page))+
              '#else\n'+field('app_envelope', record['envelope_sha384'])+'#endif\n')
    return {'app_includes.inc': includes, 'app_window.inc': cls, 'app_fixture.h': header, 'bsd_init.c': bsd, 'kern_exec.c': kern}


def window_sources(out):
    adapted = out/'storage-runtime/build/sp11-nvme-storage-sources'
    for name in ('RootTransportLayout.h', 'RootDiagnostics.h', 'RootPublication.h', 'RootWindowRead.h', 'VerifiedTableCache.h'):
        require(sha(adapted/name) == sha(check('ShengUfs')/name), 'window header: '+name)
    original = (adapted/'NativeUfs.cpp').read_text()
    # Keep the actual read-only child and its verification methods intact. No controller, store, log writer or root publisher.
    def cut(start, end):
        i, j = storage.unique(original, start), storage.unique(original, end)
        require(i < j, 'storage slice')
        return original[i:j]
    includes = cut('#include <IOKit/IOService.h>', '#include "GccUfs.h"')
    cls = cut('static volatile uint64_t gWindowRequests', 'OSDefineMetaClassAndStructors (NativeUfsBlock, IOBlockStorageDevice)')
    cls += 'OSDefineMetaClassAndStructors (NativeUfsBlock, IOBlockStorageDevice)\n'
    cls += 'extern "C" {\n'+cut('volatile uint32_t native_ufs_blocks_published = 0;', '// One row of command and wait statistics')
    cls += cut('void NativeUfsBlock::free ()', '// Ordered publication of the root windows.')
    cls += cut('static bool mediaWithUuidExists (', '// What sits below the window')
    require(not any(s in cls for s in ('hostWrite', 'native_ufs_store_', 'sp11Nvme', 'NativeUfs::', 'read32 (', 'write32 ('))
            and all(s in cls for s in ('vrootVerifyBlock (', 'vr_open_header (', 'vr_open (', 'ufsReadWindow (',
                    'return kIOReturnNotWritable;', 'native_ufs_block_authenticates (', 'mach_vm_protect (')), 'window boundary')
    return includes, cls


def commands(out):
    dest = out/PROFILE
    common = ['-DDENALI_TCG_APP=1', '-iquote', str(dest), '-iquote', str(ROOT/'probe')]
    yield from apfs.bsd_commands(out, dest, common)
    yield window_command(out, dest, common, 'virt_app')


def window_command(out, dest, common, stem):
    work = out/'storage-runtime/build'
    src = work/'sheng-source-storage'
    require(stem in ('virt_app', 'virt_system'), 'secondary window only')
    cmd = json.loads((src/'NativeUfs.command.json').read_text())
    require({'-DNATIVE_VERIFIED_BLOCK=1', '-DNATIVE_VERIFIED_POLICY_HANDOFF=1', '-DNATIVE_UFS_SOURCE_API=1'} <= set(cmd),
            'window source configuration')
    for old, new in [(work/'sp11-nvme-storage-sources/NativeUfs.cpp', ROOT/f'probe/{stem}.cpp'),
                     (src/'NativeUfs.o', dest/f'{stem}.o'), (src/'NativeUfs.d', dest/f'{stem}.d')]:
        require(cmd.count(str(old)) == 1, 'window compiler token '+old.name)
        cmd[cmd.index(str(old))] = str(new)
    iokit = out/'tree'/bootstrap.OBJ/'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'
    return cmd+common, json.loads(iokit.read_text().strip().rstrip(','))['directory']


def members(out):
    src = out/'storage-runtime/build/sheng-source-storage'
    return [*(src/name for name in REUSE), out/PROFILE/'virt_app.late.o']


def build(out):
    tree, dest = out/'tree', out/PROFILE
    require(shutil.disk_usage(out).free > 10*2**30 and not dest.is_symlink(), 'workspace or disk space')
    dest.mkdir(exist_ok=True)
    if not (dest/'md0.hfs').exists():
        with tempfile.TemporaryDirectory(prefix='denali-app-root-') as w:
            tmp = Path(w).resolve()
            (tmp/'root/System/Volumes/Preboot/Cryptexes/App').mkdir(parents=True)
            (dest/'md0.hfs').write_bytes(c2.fixture(tmp, 'hfs'))
        (dest/'md0.sha256').write_text(sha(dest/'md0.hfs')+'\n')
    payloads(out, 'cached')
    files = apfs.compile_probe(out, dest, sources(out), commands(out))
    link_window(tree, dest, files, PROFILE, 'virt_app', members(out), dest/ARCHIVE, PROBES)
    collection.build(out, PROFILE, *collection.inputs(False))


def link_window(tree, dest, files, profile, stem, units, archive, probes):
    require((profile, stem) in (('virt-app', 'virt_app'), ('virt-system', 'virt_system')), 'secondary volume link')
    subprocess.run(['llvm-objcopy', '--remove-section=__DATA,__mod_init_func', '--globalize-symbol=__GLOBAL__sub_I_'+stem+'.cpp',
                    dest/(stem+'.o'), dest/(stem+'.late.o')], check=True, timeout=30)
    archive.unlink(missing_ok=True)
    env = dict(runtime.environment(), ZERO_AR_DATE='1')
    subprocess.run(['xcrun', 'ar', 'rcs', archive, *units], check=True, timeout=60, env=env)
    kernel = dest/'mach.development.bcm2837'
    cmd = bootstrap.link_argv(tree, files, kernel, profile)
    (dest/'link.argv.json').write_text(json.dumps(cmd, indent=2))
    with (dest/'link.log').open('w') as log:
        result = subprocess.run(cmd, cwd=tree, env=env, timeout=180, check=False, stdout=log, stderr=subprocess.STDOUT)
    require(not result.returncode, (dest/'link.log').read_text()[-3200:])
    seal = tree/'scripts/seal-source-crypto-kernel.py'
    require(sha(seal) == sha(CORE/'scripts'/seal.name), 'kernel sealer drift')
    subprocess.run([sys.executable, '-B', seal, kernel], cwd=tree, env=env, check=True, timeout=120)
    report = bootstrap.verify_kernel(kernel, profile)
    report.update(archive=sha(archive), probe={name: sha(ROOT/'probe'/name) for name in probes})
    (dest/'verified.json').write_text(json.dumps(report, indent=2)+'\n')
    print('linked', report['sha256'])


def audit(out):
    tree, dest = out/'tree', out/PROFILE
    kernel, archive = dest/'mach.development.bcm2837', dest/ARCHIVE
    report = bootstrap.verify_kernel(kernel, PROFILE)
    report.update(archive=sha(archive), probe={name: sha(ROOT/'probe'/name) for name in PROBES})
    require(json.loads((dest/'verified.json').read_text()) == report, 'App window provenance')
    generated = sources(out)
    for name, text in generated.items():
        require((dest/name).read_text() == text, 'App source drift '+name)
    for cmd, _ in commands(out):
        obj = Path(cmd[cmd.index('-o')+1])
        require(json.loads((dest/(obj.name+'.argv.json')).read_text()) == cmd, 'App command drift')
    units = members(out)
    names = [s for s in run('xcrun', 'ar', 't', archive).splitlines() if s.endswith('.o')]
    require(names == [p.name for p in units] and all(subprocess.check_output(['xcrun', 'ar', 'p', archive, p.name],
            timeout=30) == p.read_bytes() for p in units), 'App archive membership')
    require('__GLOBAL__sub_I_virt_app.cpp' in bootstrap.defined_symbols(units[-1]) and
            '__mod_init_func' not in run('xcrun', 'otool', '-l', units[-1]), 'late App window constructor')
    files = [Path(x) for x in (tree/bootstrap.OBJ/'link.filelist').read_text().splitlines()]
    require(bootstrap.link_argv(tree, files, kernel, PROFILE) == json.loads((dest/'link.argv.json').read_text()), 'App link argv')
    link_map = kernel.with_suffix('.map').read_bytes().partition(b'# Sections:')[0].decode()
    require(re.findall(r'libDenaliVirtApp\.a\(([^)]+)\)', link_map) == names and 'NativeUfs.late.o' not in link_map and
            'SP11NvmeRootTransport' not in link_map, 'board transport or incomplete App link')
    return {'kernel': report['sha256'], 'archive': report['archive'], 'members': names, 'probe': report['probe'],
            'derived': {name: sha(dest/name) for name in generated}, 'md0_sha256': sha(dest/'md0.hfs')}


def transfers(case, reads, requests, verified, rows):
    require(case in CASES, 'unknown App mode')
    app, table = MIB//PAGE, (MIB+SIZE)//PAGE
    full = [(table+i, min(32, TABLE//PAGE-i)) for i in range(0, TABLE//PAGE, 32)]
    require(reads[:5] == [(0, 1), *full], 'layout or first table pass')
    if case == 'bad-table':
        require(len(reads) == 5 and not requests and not verified, 'bad table published')
        return
    image_ops = [(lba, n) for lba, n in reads[5:] if lba < table]
    table_ops = [(lba, n) for lba, n in reads[5:] if lba >= table]
    wanted = []
    for block_no, count in requests:
        require(0 < count <= SIZE//512-block_no, 'App request extent')
        first, last = block_no//8, (block_no+count+7)//8
        wanted.extend((app+i, min(32, last-i)) for i in range(first, last, 32))
    require(image_ops and image_ops == wanted and all(app <= lba <= table-n for lba, n in image_ops), 'App request or snapshot')
    indexes = [lba-app+i for lba, n in image_ops for i in range(n)]
    cached = case == 'cached'
    require(verified == [(0 if cached else i, PAGE) for i in indexes], 'App vr_verify_block coverage')
    fills = list(dict.fromkeys(i//128 for i in indexes)) if cached else []
    if cached:
        outside = [(b, n) for b, n in table_ops if n != 1]
        require(outside == full and [(b, n) for b, n in table_ops if n == 1] == [(table+i, 1) for i in fills],
                'table cache reads and fresh envelope digest')
    else:
        require(not table_ops, 'wired policy re-read')
    hits = len(indexes)-len(fills) if cached else 0
    require(rows[-3:] == [(13, len(indexes), len(indexes), 0), (14, hits, len(fills), 0),
            (15, len(requests), sum(n*512 for _, n in requests), 0)], 'App counters vs actual reads')


def verify(case, cpu, symbols, observed):
    def records(name):
        return data.records(cpu, symbols, name)
    rows = records(EVENT)
    print(case, 'App events:', rows)
    reads, requests, checks = records(READ), records(REQUEST), records('_vr_verify_block')
    print('transport', len(reads), 'requests', len(requests), 'block checks', len(checks))
    bad, cached = case == 'bad-table', case != 'wired'
    expected = [(1, 0, 0, 144), (2, 1, 3, c2.MD_SIZE), (3, int(not bad), 4 if bad else 0, 2048 if case == 'cached' else 0)]
    if bad:
        expected += [(5, 0, 1, 0), (13, 0, 0, 0), (14, 0, 0, 0), (15, 0, 0, 0)]
        require(rows == expected, 'corrupted external table refusal')
    else:
        expected += [(4, 1, 1, 1), (5, 1, 1, 0), (6, 1, 1, 1), (7, 1, 1, 1), (8, 0, 0, 0), (9, 1, 1, 1)]
        require(len(rows) == 15 and rows[:9] == expected and rows[9][0:2] == (10, 0) and 8 <= rows[9][2] <= MIB and
                rows[9][3] == 1 and rows[10:12] == [(11, 0, 0, 1), (12, 0, 0, 0)], 'App APFS mount, plist or unmount')
    steps = ['_vfsinit', '_native_apfs_probe_checkpoint', START, POLICY, READ, CONFIG]+([CACHED] if cached else ['_vr_open'])
    steps += ([] if bad else [DEVICE])+['_IOKitBSDInit', '_IOFindBSDRoot', '_mdevadd', '_devfs_kernel_mount',
              '_load_init_program', MOUNT, READY]
    steps += ([] if bad else [SELECT, DIGEST, '_mount', '_unmount'])+[FINISH, '_load_init_program_at_path', '_panic']
    require([p for p in observed if p in steps] == steps and 'pci_nvme_' not in cpu, 'App call order or disk transport')
    config, = records(CONFIG)
    require(config[0] and config[2:] == (MIB, SIZE) and all(v[0] == config[0] and v[1] for v in requests+records(DEVICE)),
            'App provider or geometry')
    require(len(records('_vr_open_header')) == 3+int(cached) and len(records('_vr_open')) == int(not cached) and
            all(r[1] == 544 and r[3] == 1 for r in records('_vr_open_header')) and
            all(r[1] == 544+TABLE and r[3] == 1 for r in records('_vr_open')), 'header vs wired verification')
    segments = cpu.split(f' PC={symbols[EVENT]:016x} ')
    headers = data.records(segments[1], symbols, '_vr_open_header')
    require(len(headers) == 3 and headers[0][0] % PAGE == 80 and headers[0][2] and
            headers == [(headers[0][0]+i*544, 544, headers[0][2], 1) for i in range(3)], 'VROOTB01 contiguous three headers')
    selected, = data.records(segments[2], symbols, '_vr_open_header' if cached else '_vr_open')
    require(not selected[0] % PAGE and selected[0] != headers[0][0]-80 and selected[2] != headers[0][2] and
            [r[:3] for r in records(CACHED)] == [(config[0], headers[2][0], TABLE)]*cached, 'App selection or protected copy')
    require(all(lun == 0 and dst and 0 < n <= 32 for lun, _, n, dst in reads) and all(v and src for v, _, src, _ in checks),
            'App read transport arguments')
    require([dst+i*PAGE for _, lba, n, dst in reads if MIB//PAGE <= lba < (MIB+SIZE)//PAGE for i in range(n)] ==
            [r[2] for r in checks], 'App read-to-verifier snapshot mismatch')
    if bad:
        require(not any(s in observed for s in (DEVICE, REQUEST, SELECT, BIND, AUTH, DIGEST, '_mount', '_unmount')),
                'publication or mount on invalid table')
    else:
        require(len(records(SELECT)) == len(records(DEVICE)) == len(records('_mount')) == len(records('_unmount')) == 1 and
                len(records(DIGEST)) == 4 and len({r[0] for r in records(DIGEST)}) == 1 and
                any(r[0] == config[0] for r in records(AUTH)) and BIND in observed and '_vfs_fsadd' in observed,
                'binding, mount or provider mismatch')
        identity, = records(SELECT)
        query = records(DIGEST)
        require(query[0][1] != identity[0] and all(r[1] == identity[0] for r in query[1:]) and
                [r[0] for r in records(BIND)] == [query[0][0]] and len({r[2] for r in query}) == 1,
                'unexpected UUID identity, digest pointer or BSD number')
        bound = [(i, r[2]) for i, s in enumerate(segments) for r in data.records(s, symbols, AUTH) if r[0] == config[0]]
        require(bound == [(5, 0), (6, query[1][2]), (6, query[2][2]), (8, 0), (8, query[3][2])] and
                len(data.records(segments[6], symbols, READ)) == 4*cached and data.records(segments[7], symbols, '_mount') and
                data.records(segments[11], symbols, '_unmount'), 'App provider recheck, digest read, mount or unmount timing')
        info_reads = data.records(segments[10], symbols, '_vn_rdwr')
        require(len(info_reads) == 1 and info_reads[0][0] == 0 and info_reads[0][3] == 8, 'expected one plist prefix read')
    transfers(case, [(r[1], r[2]) for r in reads], [(r[2], r[3]) for r in requests], [(r[1], r[3]) for r in checks], rows)
    return {'case': case, 'mounted_read_only': not bad, 'table_refused': bad, 'cache_slots': rows[2][3],
            'provider_binding': not bad, 'info_plist_bytes': 0 if bad else rows[9][2], 'clean_unmount': not bad,
            'initial_table_reads': 4, 'digest_table_reads': 4 if case == 'cached' else 0,
            'request_verification': 'not published' if bad else 'every requested block; same snapshot',
            'failed_requests': rows[-3][3], 'integrity_failures': rows[-1][3]}


def exercise(out, case, *, replay=False, single=False):
    prefix = ('app-single-' if single else 'app-')+case
    stamp, console, trace = (ROOT/'build'/(prefix+x) for x in ('.json', '-console.log', '-trace.log'))
    with tempfile.TemporaryDirectory(prefix='denali-app-') as w:
        tmp = Path(w).resolve()
        report = c2.stage(tmp, out, True, app_case=case)
        require(report['profile'] == PROFILE and report['adt_keys'] == ['RAMDisk', 'RootPolicies', 'TrustCache'] and
                report['branches'] == 0, 'wrong App staging')
        symbols = c2.addresses(out/PROFILE/'mach.development.bcm2837', report['text_delta'], POINTS)
        if replay:
            log, cpu = console.read_text(), trace.read_text()
        else:
            log, cpu = c2.trace(tmp, symbols, True, prefix, 'cortex-a710')
        adt = (tmp/'synthetic/EFI/UniXNU/Payloads/kernel.macho.adt').read_bytes()
        inputs = {'staged': report, 'console': sha(console), 'trace': sha(trace), 'normalized_adt': hash_bytes(normalized_adt(adt))}
        if replay:
            require(json.loads(stamp.read_text()) == inputs, 'App trajectory provenance')
        cpu = block.unique_entries(cpu)
        observed = c2.verify(log, cpu, report, symbols)
        result = verify(case, cpu, symbols, observed)
        result.update(c2.check_runtime(cpu, out/(PROFILE+'-fileset')/'kernel.macho', report, symbols, observed, 'hfs'))
        if not replay:
            stamp.write_text(json.dumps(inputs, indent=2)+'\n')
        return result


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
    apfs.storage_inputs(out)
    if args.build:
        build(out)
    report = audit(out)
    if args.build and not (args.case or args.record):
        return
    if args.case:
        print(exercise(out, args.case, single=True))
        return
    runs = [exercise(out, name, replay=args.replay) for name in CASES]
    require(runs[0]['info_plist_bytes'] == runs[2]['info_plist_bytes'], 'App file size disagreement')
    report.update(profile=PROFILE, cases=runs, fileset=sha(out/(PROFILE+'-fileset')/'kernel.macho'),
                  volume=layout()[1], policy_bundle=sha(out/'storage-runtime/build/sheng-source-storage/root-policies.bin'),
                  scope='TCG secondary App APFS mount. Read-only memory transport and reference policy, not a boot plan or install key.')
    content = json.dumps(report, sort_keys=True, indent=2)+'\n'
    evidence = ROOT/'evidence/app-tcg.json'
    if args.record:
        evidence.write_text(content)
    require(evidence.read_text() == content, 'App evidence drift')
    print('PASS: App secondary APFS in TCG only; no OS, SystemOS, execution or deployment')


if __name__ == '__main__':
    main()
