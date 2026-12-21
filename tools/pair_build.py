"""Reproduce the optional BSD storage call and a read-only TCG derivative of the ordered root publisher."""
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
import collection
import pair_fixture as fixture
import runtime
import storage
from apfs import substitute
from pair_fixture import PROFILE
from r0 import CORE, require, sha
from sources import ROOT, check

from probe import run

ARCHIVE = 'libDenaliVirtPair.a'
PROBES = ('pair_transport.inc', 'nvme_ro.h', 'nvme_ro.c', 'nvme_window.h', 'virt_nvme.cpp', 'apfs_nostore.cpp')
REUSE = (*block.REUSED, 'SourceStorage.o', 'SourceRootBinding.o', 'NativeRamBlock.late.o')
PATCH = '25c377c60db417b15fcc137acf380f0319cbff9d5ba012af1907f3485602b584'


def bsd_source(out):
    original = (out/'tree/.cache/xnu-work/bsd/kern/bsd_init.c').read_text()
    patch = check('sheng')/'patches/xnu-12377/source-storage-runtime.patch'
    require(sha(patch) == PATCH and original.count('native_source_storage_start') == 0, 'storage patch or original changed')
    hunk = patch.read_text().splitlines(keepends=True)[4:]
    require(len(hunk) == 6 and ''.join(row[0] for row in hunk) == ' ++++ ' and
            hunk[0] == ' \tvfsinit();\n' and hunk[-1] == ' #if DEVELOPMENT || DEBUG\n', 'expected storage patch context')
    body = substitute(original, hunk[0][1:]+hunk[-1][1:], ''.join(row[1:] for row in hunk))
    # Observe the original result, without changing the decision or enabling owner trust.
    site = '\t\t\t\tnative_owner_root_checkpoint(autherr, owner, device);\n'
    event = ('\t\t\t\textern void denali_pair_event(uint64_t, uint64_t, uint64_t, uint64_t);\n'
             '\t\t\t\tdenali_pair_event(8, (uint32_t)rootdev, (uint32_t)device,\n'
             '\t\t\t\t    (uint64_t)readonly | (uint64_t)(!strcmp(vfs_statfs(root_mount)->f_fstypename, "apfs")) << 1);\n')
    body = substitute(body, site, site+event)
    require(body.replace(event, '').split('int autherr = VNOP_IOCTL(')[1] == original.split('int autherr = VNOP_IOCTL(')[1] and
            body.index('vfsinit();') < body.index('native_source_storage_start();') < body.index('native_apfs_load_probe();') and
            'if (autherr && !owner_authorized)' in body, 'unexpected change to root authentication')
    return body


def transport():
    # Keep the older signed HFS+ probe intact. The only changes to the isolated queue implementation are
    # synthetic disk identity and bounds; even the per-page Read command and failure paths are identical.
    probe = ROOT/'probe'
    src = (probe/'nvme_ro.c').read_text()
    header = substitute((probe/'nvme_window.h').read_text(), 'ROOT_PAGES 4096u', 'ROOT_PAGES 19200u')
    header = substitute(header, 'ROOT_SECTORS 131072u', 'ROOT_SECTORS 262144u')
    src = substitute(src, 'C2Synthetic'.ljust(20), 'C2PairOnly'.ljust(20))
    src = substitute(src, 'Exactly one 16 MiB synthetic partition', 'Exactly one 75 MiB synthetic partition')
    src = substitute(src, '{[14] = 3, [15] = 231}', '{[14] = 4, [15] = 176}')
    src = substitute(src, "[15] = 107, [31] = 7, [33] = 0x80, [40] = 0xff, [41] = 0xff,\n"
                     "        [56] = 'C', [58] = '2', [60] = 'R', [62] = 'o', [64] = 'o', [66] = 't'",
                     "[14] = 4, [15] = 177, [30] = 4, [31] = 178, [33] = 0x80, [40] = 0xff, [41] = 0xd7, [42] = 2,\n"
                     "        [56] = 'C', [58] = '2', [60] = 'P', [62] = 'a', [64] = 'i', [66] = 'r'")
    return {'nvme_window.h': header, 'nvme_ro.c': src, 'virt_nvme.cpp': (probe/'virt_nvme.cpp').read_text(),
            'pair_transport.inc': (probe/'pair_transport.inc').read_text()}


def publisher(out):
    adapted = out/'storage-runtime/build/sp11-nvme-storage-sources'
    kit = check('ShengUfs')
    transforms = storage.transforms()['after_sha256']
    require(all(sha(adapted/n) == transforms['ShengUfs/'+n] for n in ('NativeUfs.cpp', 'RootLayout.h')) and
            all(sha(adapted/n) == sha(kit/n) for n in ('RootWindowRead.h', 'RootTransportLayout.h', 'RootDiagnostics.h',
                'RootPublication.h', 'VerifiedTableCache.h')), 'publisher input drift')
    body = (adapted/'NativeUfs.cpp').read_text()
    def clip(start, end):
        i, j = storage.unique(body, start), storage.unique(body, end)
        require(i < j, 'read-only source range')
        return body[i:j]
    # No register probes, controller implementation, persistent store, boot log or export region.
    src = ('// SPDX-License-Identifier: BSD-2-Clause-Patent\n'+clip('#include <IOKit/IOService.h>', '#include "GccUfs.h"')+
           '#include "RootDiagnostics.h"\n'+clip('static UfsRootDiagnostics gRootDiagnostic;', 'static uint32_t read32 (')+
           clip('static bool contains (', 'bool NativeUfs::waitSet (')+'#include "pair_transport.inc"\n'+
           clip('struct StoreGeometry {', 'uint64_t gStoreRegionFirst,')+
           clip('static volatile uint64_t gWindowRequests', '// One row of command and wait statistics')+
           clip('void NativeUfsBlock::free ()', '// Memory snapshot (native-ufs-probe=13)')+
           body[storage.unique(body, 'bool NativeUfs::start (IOService *provider)'):])
    require(not any(s in src for s in ('read32 (', 'write32 (', 'hostWrite', 'native_ufs_store_', 'sp11NvmeRoot',
            'mapPhys (', 'native_ufs_log_', 'native_ufs_export_')) and all(s in src for s in ('ufsPublishRootWindows (',
            'ufsPrepareRootWindows (', 'ufsBuildRootPlan (', 'native_ufs_source_create (', 'kernel_thread_start (publishThread',
            'ufsMediaHasAncestor (', 'return kIOReturnNotWritable;', 'vr_open (', 'vr_verify_block (')), 'publisher boundary')
    # Read-only checkpoints; no changes to selection, dispatch, wait bounds or failure cleanup.
    for site, insertion in [
        ('  // Prepare all windows or publish none. Diagnostics never decide policy.',
         '  denali_pair_event(2, gPublicationPlan.count, gPublicationPlan.order[0], gPublicationPlan.order[1]);'),
        ('      gRootDiagnostic.prepared = gPending;', '      denali_pair_event(3, index, (uintptr_t)device, gPending);'),
        ('  if (!device) return;\n  if (gPendingAttached[index]) device->detach (gPendingProvider);',
         '  denali_pair_event(4, index, (uintptr_t)device, gPendingAttached[index]);'),
        (('    gPending = 0;\n    gRootDiagnostic.result = result.phase == UfsRootPhase::Identity ? kIOReturnNotPrivileged :\n'
          '      result.phase == UfsRootPhase::Schedule ? kIOReturnNoResources : kIOReturnError;'),
         '    denali_pair_event(5, unsigned(result.phase), result.index, gRootDiagnostic.verify);'),
        ('      return ready;\n    }\n    void discard (unsigned index) { discardPendingWindow (index); }',
         '      denali_pair_event(6, index, (uintptr_t)device, ready);'),
        ('  UfsRootPublicationResult result = ufsPublishRootWindows (operations, gPublicationPlan);',
         '  denali_pair_event(7, unsigned(result.phase), result.index, result.published);'),
        ('  completion->action (completion->target, completion->parameter, result, done);',
         '  denali_pair_event(9, (uintptr_t)this, static_cast<uint32_t>(result), done);'),
        ('        gRootDiagnostic.stage = "read block integrity";',
         '        denali_pair_event(10, index, static_cast<uint32_t>(status), length);')]:
        before = 'return ready;' in site or 'completion->action' in site
        src = substitute(src, site, insertion+'\n'+site if before else site+'\n'+insertion)
    return src


def sources(out):
    return {**transport(), 'bsd_init.c': bsd_source(out), 'NativeUfs.cpp': publisher(out)}


def queue_commands(base, dest, common):
    for name, obj in [('nvme_ro.c', 'bsd/DEVELOPMENT/bsd_init.o'), ('virt_nvme.cpp', 'iokit/DEVELOPMENT/IOPlatformExpert.cpo')]:
        recipe = json.loads((base/(obj+'.json')).read_text().strip().rstrip(','))
        cmd = recipe['arguments']
        require(Path(recipe['directory'])/recipe['output'] == base/obj and cmd.count(recipe['file']) == 1 and
                cmd[cmd.index('-o')+1] == recipe['output'] and not set(cmd).intersection(('-MD', '-MJ', '-MMD', '-MF')),
                'read-only queue compile record')
        cmd[cmd.index(recipe['file'])] = str(dest/name)
        cmd[cmd.index('-o')+1] = str((dest/name).with_suffix('.o'))
        yield cmd+common, recipe['directory']


def commands(out):
    yield from publisher_commands(out, PROFILE)


def publisher_commands(out, profile):
    require(profile in (PROFILE, 'virt-triad'), 'isolated root publisher')
    dest, base = out/profile, out/'tree'/bootstrap.OBJ
    work = out/'storage-runtime/build'
    src = work/'sheng-source-storage'
    variant = '-DDENALI_TCG_PAIR=1' if profile == PROFILE else '-DDENALI_TCG_TRIAD=1'
    common = [variant, '-DDENALI_TCG_ROOT=1', '-iquote', str(dest), '-iquote', str(ROOT/'probe')]
    bsd, cwd = next(apfs.bsd_commands(out, dest, []))
    require(bsd.count('XNU_OWNER_ROOT_AUDIT=0') == bsd.count('XNU_OWNER_ROOT_TRUST=0') == 1, 'unexpected owner flags')
    bsd[bsd.index('XNU_OWNER_ROOT_AUDIT=0')] = 'XNU_OWNER_ROOT_AUDIT=1'
    if profile == 'virt-triad':
        require({'CONFIG_SECURE_BSD_ROOT', 'DEVELOPMENT', 'XNU_TARGET_OS_OSX'} <= set(bsd), 'triad root enforcement')
        bsd.append(variant)
    yield bsd, cwd
    yield from queue_commands(base, dest, common)
    for name, original, derived, obj in [
        ('NativeUfs', work/'sp11-nvme-storage-sources/NativeUfs.cpp', dest/'NativeUfs.cpp', 'iokit/DEVELOPMENT/IOPlatformExpert.cpo'),
        ('RootAnchor', src/'RootAnchor.c', dest/'fixtures/TestAnchor.c', 'osfmk/DEVELOPMENT/startup.o'),
        ('SourceStorage', work/'sp11-nvme-storage-sources/SourceStorage.cpp', ROOT/'probe/apfs_nostore.cpp',
         'iokit/DEVELOPMENT/IOPlatformExpert.cpo')]:
        if name == 'RootAnchor' and profile != PROFILE:
            continue  # The triad must use the unmodified storage-runtime RootAnchor.o instead.
        cmd = json.loads((src/(name+'.command.json')).read_text())
        cwd = json.loads((base/(obj+'.json')).read_text().strip().rstrip(','))['directory']
        for old, new in [(original, derived), (src/(name+'.o'), dest/(derived.stem+'.o')),
                         (src/(name+'.d'), dest/(derived.stem+'.d'))]:
            require(cmd.count(str(old)) == 1, 'compiler token '+old.name)
            cmd[cmd.index(str(old))] = str(new)
        if name == 'SourceStorage':
            cmd.append('-DDENALI_TCG_APFS=1')  # Compile the unchanged fail-closed no-store monitor only.
        yield cmd+common, cwd


def members(out):
    src, dest = out/'storage-runtime/build/sheng-source-storage', out/PROFILE
    return [*(src/n for n in REUSE), *(dest/n for n in ('NativeUfs.late.o', 'TestAnchor.o', 'apfs_nostore.o',
                                                        'nvme_ro.o', 'virt_nvme.o'))]


def provenance(out):
    dest = out/PROFILE
    result = bootstrap.verify_kernel(dest/'mach.development.bcm2837', PROFILE)
    result.update(archive=sha(dest/ARCHIVE), probe={s: sha(ROOT/'probe'/s) for s in PROBES},
                  fixtures=sha(dest/'fixtures/hashes.json'), patch=PATCH)
    return result


def build(out):
    dest = out/PROFILE
    require(not dest.is_symlink() and shutil.disk_usage(out).free > 11*2**30, 'pair workspace or disk space')
    dest.mkdir(exist_ok=True)
    if not (dest/'fixtures').exists():
        fixture.create(dest/'fixtures')
    fixture.inputs(dest/'fixtures')
    files = apfs.compile_probe(out, dest, sources(out), commands(out), bsd_members=('bsd_init.o',))
    link_publisher(out, PROFILE, files, members(out), provenance)


def link_publisher(out, profile, files, units, describe):
    tree, dest = out/'tree', out/profile
    archive = dest/{PROFILE: ARCHIVE, 'virt-triad': 'libDenaliVirtTriad.a'}[profile]
    subprocess.run(['llvm-objcopy', '--remove-section=__DATA,__mod_init_func', '--globalize-symbol=__GLOBAL__sub_I_NativeUfs.cpp',
                    dest/'NativeUfs.o', dest/'NativeUfs.late.o'], check=True, timeout=30)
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
    record = describe(out)
    (dest/'verified.json').write_text(json.dumps(record, indent=2)+'\n')
    print('linked', record['sha256'])
    collection.build(out, profile, *collection.inputs(False))


def audit(out):
    return audit_publisher(out, PROFILE, provenance(out), sources(out), members(out))


def audit_publisher(out, profile, record, generated, units):
    dest, tree = out/profile, out/'tree'
    library, anchor, excluded = {PROFILE: (ARCHIVE, 'TestAnchor.o', 'RootAnchor.o'),
                                 'virt-triad': ('libDenaliVirtTriad.a', 'RootAnchor.o', 'TestAnchor.o')}[profile]
    kernel, archive = dest/'mach.development.bcm2837', dest/library
    require(json.loads((dest/'verified.json').read_text()) == record, 'publisher source drift')
    for name, text in generated.items():
        require((dest/name).read_text() == text, 'pair derivative: '+name)
    for cmd, _ in publisher_commands(out, profile):
        obj = Path(cmd[cmd.index('-o')+1])
        require(json.loads((dest/(obj.name+'.argv.json')).read_text()) == cmd, 'pair compile recipe: '+obj.name)
    files = [Path(x) for x in (tree/bootstrap.OBJ/'link.filelist').read_text().splitlines()]
    require(bootstrap.link_argv(tree, files, kernel, profile) == json.loads((dest/'link.argv.json').read_text()), 'publisher link argv')
    require('_native_source_storage_start' in run('xcrun', 'nm', '-uj', dest/'bsd_init.o').splitlines() and
            '_native_source_storage_start' not in run('xcrun', 'nm', '-uj', tree/bootstrap.OBJ/'bsd/DEVELOPMENT/bsd_init.o') and
            '__GLOBAL__sub_I_NativeUfs.cpp' in bootstrap.defined_symbols(dest/'NativeUfs.late.o') and
            '__mod_init_func' not in run('xcrun', 'otool', '-l', dest/'NativeUfs.late.o'), 'BSD call or delayed registration')
    names = [n for n in run('xcrun', 'ar', 't', archive).splitlines() if n.endswith('.o')]
    require(names == [p.name for p in units] and all(subprocess.check_output(['xcrun', 'ar', 'p', archive, p.name],
            timeout=30) == p.read_bytes() for p in units), 'publisher member bytes')
    link_map = kernel.with_suffix('.map').read_bytes().decode(errors='replace')
    header = link_map.partition('# Sections:')[0]
    require(re.findall(re.escape(library)+r'\(([^)]+)\)', header) == names and 'SP11NvmeRootTransport' not in header and
            excluded not in header and 'libShengSourceStorage' not in header, 'unexpected transport or anchor')
    def definitions(suffix):
        index, = re.findall(r'^\[\s*(\d+)\] .*'+re.escape(suffix)+'$', header, re.MULTILINE)
        return set(re.findall(rf'\[\s*{index}\] (\S+)$', link_map, re.MULTILINE))
    # ld also names a local panic path _native_ufs_store_mode.cold.1; it is not a callable store API.
    guard = {apfs.MODE, *apfs.GUARD}
    require(bootstrap.defined_symbols(dest/'apfs_nostore.o') == guard and
            {s for s in bootstrap.defined_symbols(kernel) if s.startswith('_native_ufs_store_')} == guard and
            {'_native_owner_root_accepted', '_native_owner_root_mount_device', '_native_owner_root_checkpoint'} <=
            definitions('/'+profile+'/bsd_init.o') and '_native_source_storage_start' in definitions('(SourceStorage.o)') and
            '_verified_root_key' in definitions('('+anchor+')') and '_native_ufs_source_create' in definitions('(NativeUfs.late.o)')
            and guard <= definitions('(apfs_nostore.o)'),
            'root audit must not resolve to the weak stubs; storage, anchor and store providers must match')
    if profile == 'virt-triad':
        require({'_denali_recovery_stop', '_IOSetRecoveryBoot', '_IOFindBSDRoot'} <= definitions('/virt-triad/IOKitBSDInit.cpo')
                and {'_panic', '_panic_trap_to_debugger', '_panic_spin_forever'} <= definitions('/virt-triad/debug.o') and
                {'_denali_triad_stop', '_denali_triad_limit', '_denali_triad_read'} <= definitions('(NativeUfs.late.o)'),
                'triad recovery, panic or transport provider')
    return {'kernel': record['sha256'], 'archive': record['archive'], 'members': names, 'probe': record['probe'],
            'patch': PATCH, 'derived': {n: sha(dest/n) for n in generated}, 'source_storage': sha(units[4]),
            'owner_root_audit': True, 'owner_root_trust': False}


def host(out):
    kit = check('ShengUfs')
    test = kit/'tests/RootPublication.cpp'
    with tempfile.TemporaryDirectory(prefix='denali-pair-host-') as w:
        tmp = Path(w).resolve()
        runtime.host_provider(tmp)
        inputs = fixture.verify(out/PROFILE/'fixtures', tmp)
        subprocess.run(['xcrun', '--sdk', 'macosx', 'clang++', '-std=c++17', '-O1', '-g', '-UNDEBUG',
                        '-fsanitize=address,undefined', '-fno-sanitize-recover=all', test, '-o', tmp/'publish'],
                       cwd=tmp, check=True, timeout=60)
        text = run(tmp/'publish')
        require(text.startswith('PASS: complete preparation or rollback, dispatch failure, SystemOS first/OS last,') and
                'retained started devices, bounded valid ancestry' in text, 'upstream publication controls')
        print(text.strip())
    return dict(inputs, upstream_test=sha(test), publication=sha(kit/'RootPublication.h'), sanitizers=['address', 'undefined'])
