"""Offline and TCG test of an explicit no-recovery-variable stop. No UEFI or physical machine deployment."""
import argparse
import json
import re
import shutil
import struct
import subprocess
import sys
import zlib
from pathlib import Path

import apfs
import bootstrap
import collection
import pair
import pair_build
import runtime
import storage
from adt import decode
from objects import load_target
from pair_fixture import PROFILE as BASE
from r0 import CORE, require, sha
from sources import ROOT

from probe import run

PROFILE = 'virt-guard'
CONTROLS = {'control': 'foreign', 'panic-control': 'match'}
CASES = ('match', 'foreign', *CONTROLS, 'bad-media', 'bad-policy', 'bad-table')
DEBUG_SOURCE = 'fd749f59d773dac9cb95f8183ff9dece13f2ae2888f5da6f2efd9197acc9e5b0'
PARK = ROOT/'probe/panic_park.inc'
SPIN = '_panic_spin_forever'
SOURCE = '5cc55d800c6e141e1f2cf7ed060f4c51b780d79460091c8ae64e68e5a64510fd'
GUARD = ROOT/'probe/recovery_guard.inc'
OBJECT = 'IOKitBSDInit.cpo'
STOP = '_denali_recovery_stop'
RECOVERY = '_IOSetRecoveryBoot'
WRITE = '_PEWriteNVRAMProperty'
MUTATORS = (WRITE, '_PEWriteNVRAMBooleanProperty', '_PEWriteNVRAMPropertyWithCopy', '_PERemoveNVRAMProperty',
            '_PESyncNVRAM', '__ZN9IODTNVRAM11setPropertyEPK8OSSymbolP8OSObject', '__ZN9IODTNVRAM13setPropertiesEP8OSObject',
            '__ZN9IODTNVRAM26setPropertyWithGUIDAndNameEPKhPKcP8OSObject', '__ZN9IODTNVRAM14removePropertyEPK8OSSymbol',
            '__ZN9IODTNVRAM29removePropertyWithGUIDAndNameEPKhPKc', '__ZN9IODTNVRAM12syncInternalEb', '__ZN9IODTNVRAM4syncEv',
            '__ZN9IODTNVRAM19setPropertyInternalEPK8OSSymbolP8OSObject', '__ZN9IODTNVRAM22removePropertyInternalEPK8OSSymbol',
            '__ZN9IODTNVRAM10writeXPRAMEyPhy', '__ZN9IODTNVRAM18writeNVRAMPropertyEP15IORegistryEntryPK8OSSymbolP6OSData',
            '__ZN9IODTNVRAM19writeNVRAMPartitionEPK8OSSymbolyPhy', '__ZN9IODTNVRAM13savePanicInfoEPhy',
            '__ZN18IODTNVRAMVariables11setPropertyEPK8OSSymbolP8OSObject', '__ZN18IODTNVRAMVariables13setPropertiesEP8OSObject',
            '__ZN18IODTNVRAMVariables14removePropertyEPK8OSSymbol', '__ZN18IONVRAMCHRPHandler4syncEv',
            '__ZN16IONVRAMV3Handler7syncRawEv', '__ZN16IONVRAMV3Handler9syncBlockEv', '__ZN16IONVRAMV3Handler4syncEv',
            '__ZN17IONVRAMController4syncEv')
PANIC = ('_PEHaltRestart', '_PEHaltRestartInternal', '_PESavePanicInfo', '_PESavePanicInfoAction', '_halt_all_cpus',
         '_PE_sync_panic_buffers', '_PEInitiatePanic', '_ml_panic_trap_to_debugger', '_PE_panic_hook',
         '_kdbg_dump_trace_to_file', '_sync_internal', '_kdp_machine_reboot_type', SPIN)
UNPACK = '__ZN18IONVRAMCHRPHandler20unserializeVariablesEv'
PACK = '__ZN18IONVRAMCHRPHandler18serializeVariablesEv'
SET = '__ZN9IODTNVRAM11setPropertyEPK8OSSymbolP8OSObject'
SET_CHAIN = (SET, '__ZN9IODTNVRAM19setPropertyInternalEPK8OSSymbolP8OSObject',
             '__ZN9IODTNVRAM26setPropertyWithGUIDAndNameEPKhPKcP8OSObject', '__ZN18IONVRAMCHRPHandler11setVariableEPKhPKcP8OSObject',
             '__ZN18IONVRAMCHRPHandler19setVariableInternalEPKhPKcP8OSObject')
PE_INTERNAL = '__ZL28PEWriteNVRAMPropertyInternalPKciPKvj'
SYNC = '__ZN9IODTNVRAM4syncEv'
SYNC_INTERNAL = '__ZN9IODTNVRAM12syncInternalEb'
BANK_SYNC = '__ZN18IONVRAMCHRPHandler4syncEv'
# Caller offsets from X30 at the callee in the unmodified control. Revalidate both edges at run time.
RETURNS = {'init_set_result': (UNPACK, 0x70c), 'bank_sync_result': (SYNC_INTERNAL, 0x18c),
           'sync_result': (PE_INTERNAL, 0x1c0), 'property_result': (RECOVERY, 0xdc)}
CONNECTIONS = ('__ZN17IONVRAMController15registerServiceEj', '__ZN17IONVRAMController6selectEj',
               '__ZN17IONVRAMController9eraseBankEv', '__ZN16IOPlatformExpert23registerNVRAMControllerEP17IONVRAMController',
               '__ZN18IODTPlatformExpert23registerNVRAMControllerEP17IONVRAMController',
               '__ZN9IODTNVRAM23registerNVRAMControllerEP17IONVRAMController',
               '__ZN18IONVRAMCHRPHandler13setControllerEP17IONVRAMController',
               '__ZN16IONVRAMV3Handler13setControllerEP17IONVRAMController',
               '__ZN16IONVRAMV3Handler11setVariableEPKhPKcP8OSObject', '__ZN16IONVRAMV3Handler19setVariableInternalEPKhPKcP8OSObject')
NVRAM = set(MUTATORS).union(CONNECTIONS, SET_CHAIN, (UNPACK, PACK, PE_INTERNAL, RECOVERY))
KERNEL_INPUTS = {'IONVRAMCHRPHandler.cpp': '1cf2f60fbd4c37bfbdcb6d0a7a4843292d180d423d30425f12202907deb27643',
                 'IONVRAM.cpp': 'f295f59b8a55a50f997a64ed66383f5c2452433de84c856491c58fadf465f69e',
                 'IOPlatformExpert.cpp': '2dff047ecfb18cdedcdc6f9f97c8fa6f730e088176598865c586b91545f74a56'}
REASON = b'40A0DDD2-77F8-4392-B4A3-1E7304206516:boot-picker-bringup-reason\0'
VALUE = b'missing-boot-media\0'


def derived(original):
    require(original.count('if (!PEWriteNVRAMProperty(SYSTEM_NVRAM_PREFIX ') == 3 and original.count('nvram->sync();') == 1 and
            original.count('nvram->setProperty(') == 1 and original.count('IOSetRecoveryBoot(') == 2, 'recovery source changed')
    keep = 'kern_return_t\nIOFindBSDRoot('
    result = storage.between(original, '/*\n * Set NVRAM to boot into the right flavor of Recovery,', keep,
                             '#include "recovery_guard.inc"\n\n')
    require(result[result.index(keep):] == original[original.index(keep):] and
            'IOSetRecoveryBoot(BSD_BOOTFAIL_MEDIA_MISSING, NULL, true)' in result and
            not any(x in result for x in ('PEWriteNVRAMProperty(', 'nvram->', 'missing-boot-media', 'recover-system')),
            'changed root selector or retained recovery mutation')
    return result


def park_debug(original):
    # Preserve panic() including its arguments. Make only the terminal debugger entry park the test CPU.
    entry = '__mockable void\npanic_trap_to_debugger('
    start = original.index(entry)
    insertion = original.index('#pragma clang diagnostic pop\n', start)+len('#pragma clang diagnostic pop\n')
    require(original.count(entry) == 1 and original.index('panic_spin_forever(void) __dead2;') < start and
            insertion < original.index('if (PE_kputc == NULL)', start) < original.index('sync_internal();', start),
            'panic park must precede even the earliest panic I/O')
    return (original[:start]+'__attribute__((noinline)) '+original[start:insertion] +
            '#include "panic_park.inc"\n'+original[insertion:])


def debug_list(out):
    # The formal ignorelist uses an absolute path for this one source. Keep the same exclusion
    # for the relocated translation unit without changing the upstream list or adding an entry.
    deny = (out/'tree'/bootstrap.OBJ).parent/'san/kasan-denylist-arm64'
    original = out/'tree/.cache/xnu-work/osfmk/kern/debug.c'
    copy = out/PROFILE/deny.name
    return deny, copy, apfs.substitute(deny.read_text(), 'src:'+str(original)+'\n', 'src:'+str(copy.parent/'debug.c')+'\n')


def recipe(out, debug=False):
    tree, dest = out/'tree', out/PROFILE
    name, digest = ('debug.o', DEBUG_SOURCE) if debug else (OBJECT, SOURCE)
    original = tree/'.cache/xnu-work'/('osfmk/kern/debug.c' if debug else 'iokit/bsddev/IOKitBSDInit.cpp')
    obj = tree/bootstrap.OBJ/('osfmk' if debug else 'iokit')/'DEVELOPMENT'/name
    record = json.loads((obj.parent/(name+'.json')).read_text().strip().rstrip(','))
    cmd = record['arguments']
    flags = ('-xc', 'CONFIG_EXT_PANICLOG') if debug else ('-xc++', 'XNU_OWNER_BOOT_MANIFEST=0', '-fapple-kext')
    require(sha(original) == digest and Path(record['file']) == original and cmd.count(str(original)) == 1 and
            Path(record['directory'])/record['output'] == obj and cmd[cmd.index('-o')+1] == record['output'] and
            not set(cmd).intersection(('-MD', '-MJ', '-MMD', '-MF')) and
            all(cmd.count(f) == 1 for f in (*flags, 'XNU_TARGET_OS_OSX', 'CONFIG_SECURE_BSD_ROOT',
                                           'DEVELOPMENT', '-mkernel')), 'formal guard member record: '+name)
    if debug:
        deny, copy, _ = debug_list(out)
        flag = '-fsanitize-ignorelist='
        require([arg for arg in cmd if arg.startswith(flag)] == [flag+str(deny)], 'expected XNU sanitizer policy')
        cmd[cmd.index(flag+str(deny))] = flag+str(copy)
    cmd[cmd.index(str(original))] = str(dest/original.name)
    cmd[cmd.index('-o')+1] = str(dest/name)
    cmd.extend(['-DDENALI_TCG_RECOVERY_GUARD=1', '-iquote', str(original.parent), '-iquote', str(GUARD.parent)])
    return original, obj, cmd, record['directory']


def graph(out):
    tree, dest = out/'tree', out/PROFILE
    parent = out/BASE
    base = tree/bootstrap.OBJ
    files = [Path(s) for s in (base/'link.filelist').read_text().splitlines()]
    baseline = [Path(s) for s in (parent/'link.filelist').read_text().splitlines()]
    original = base/'iokit/DEVELOPMENT'/OBJECT
    require(baseline.count(original) == 1 and baseline.count(parent/'bsd_init.o') == 1, 'pair link members')
    subs = {parent/'bsd_init.o': dest/'bsd_init.o', original: dest/OBJECT, base/'osfmk/DEVELOPMENT/debug.o': dest/'debug.o'}
    return files, ''.join(f'{subs.get(p,p)}\n' for p in baseline)


def build(out):
    dest, tree = out/PROFILE, out/'tree'
    require(shutil.disk_usage(out).free > 11*2**30 and not dest.is_symlink(), 'guard workspace or space')
    dest.mkdir(exist_ok=True)
    _, copy, text = debug_list(out)
    copy.write_text(text)
    for debug, transform in ((False, derived), (True, park_debug)):
        original, obj, cmd, cwd = recipe(out, debug)
        (dest/original.name).write_text(transform(original.read_text()))
        (dest/(obj.name+'.argv.json')).write_text(json.dumps(cmd, indent=2))
        result = subprocess.run(cmd, cwd=cwd, timeout=120, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
        (dest/(obj.name+'.log')).write_bytes(result.stdout)
        require(not result.returncode, result.stdout[-3000:].decode(errors='replace'))
        load_target().check_object((dest/obj.name).read_bytes(), obj.name)
    for name in (pair_build.ARCHIVE, 'bsd_init.o'):
        require(not (dest/name).is_symlink(), 'redirected guard input')
        shutil.copyfile(out/BASE/name, dest/name)
    files, text = graph(out)
    (dest/'link.filelist').write_text(text)
    kernel = dest/'mach.development.bcm2837'
    link = bootstrap.link_argv(tree, files, kernel, PROFILE)
    (dest/'link.argv.json').write_text(json.dumps(link, indent=2))
    env = dict(runtime.environment(), ZERO_AR_DATE='1')
    with (dest/'link.log').open('w') as log:
        result = subprocess.run(link, cwd=tree, env=env, timeout=180, check=False, stdout=log, stderr=subprocess.STDOUT)
    require(not result.returncode, (dest/'link.log').read_text()[-2400:])
    seal = tree/'scripts/seal-source-crypto-kernel.py'
    require(sha(seal) == sha(CORE/'scripts'/seal.name), 'kernel sealer drift')
    subprocess.run([sys.executable, '-B', seal, kernel], cwd=tree, env=env, check=True, timeout=120)
    report = bootstrap.verify_kernel(kernel, PROFILE)
    report.update(guard=sha(GUARD), object=sha(dest/OBJECT), park=sha(PARK), debug=sha(dest/'debug.o'))
    (dest/'verified.json').write_text(json.dumps(report, indent=2)+'\n')
    print('linked', report['sha256'])
    collection.build(out, PROFILE, *collection.inputs(False))


def audit(out, parent):
    dest, tree = out/PROFILE, out/'tree'
    kernel = dest/'mach.development.bcm2837'
    report = bootstrap.verify_kernel(kernel, PROFILE)
    report.update(guard=sha(GUARD), object=sha(dest/OBJECT), park=sha(PARK), debug=sha(dest/'debug.o'))
    require(report == json.loads((dest/'verified.json').read_text()), 'guard binary drift')
    debug_source, debug_obj, debug_cmd, _ = recipe(out, True)
    _, copy, expected = debug_list(out)
    require(copy.read_text() == expected and (dest/debug_source.name).read_text() == park_debug(debug_source.read_text()) and
            json.loads((dest/'debug.o.argv.json').read_text()) == debug_cmd and
            bootstrap.defined_symbols(dest/'debug.o') == bootstrap.defined_symbols(debug_obj) and
            set(run('xcrun', 'nm', '-uj', dest/'debug.o').splitlines()) <= set(run('xcrun', 'nm', '-uj', debug_obj).splitlines()),
            'panic derivative, public ABI or extra import')
    require(not set(run('xcrun', 'nm', '-uj', dest/'debug.o').splitlines()).intersection(
            ('_sync_internal', '_ml_panic_trap_to_debugger', '_kdbg_dump_trace_to_file')), 'unexpected panic I/O imports')
    source, original, cmd, _ = recipe(out)
    files, text = graph(out)
    require((dest/source.name).read_text() == derived(source.read_text()) and (dest/'link.filelist').read_text() == text and
            json.loads((dest/(OBJECT+'.argv.json')).read_text()) == cmd and
            json.loads((dest/'link.argv.json').read_text()) == bootstrap.link_argv(tree, files, kernel, PROFILE) and
            sha(dest/'bsd_init.o') == sha(out/BASE/'bsd_init.o') and sha(dest/pair_build.ARCHIVE) == parent['archive'],
            'unrelated input changed in recovery guard')
    old, new = (set(run('xcrun', 'nm', '-uj', p).splitlines()) for p in (original, dest/OBJECT))
    require({WRITE, '__ZN9IODTNVRAM9metaClassE'} <= old-new and not new-old and
            not any('NVRAM' in s for s in new), 'recovery NVRAM imports or unexpected dependencies')
    defs = bootstrap.defined_symbols(dest/OBJECT)
    require(defs == bootstrap.defined_symbols(original) | {STOP} and {STOP, RECOVERY, '_IOFindBSDRoot'} <= defs,
            'changed public ABI beyond stop checkpoint')
    link_map = kernel.with_suffix('.map').read_bytes().decode(errors='replace')
    index, = re.findall(r'^\[\s*(\d+)\] .*/virt-guard/IOKitBSDInit\.cpo$', link_map, re.MULTILINE)
    require({STOP, RECOVERY, '_IOFindBSDRoot'} <= set(re.findall(rf'\[\s*{index}\] (\S+)$', link_map, re.MULTILINE)),
            'recovery provider or selector changed')
    debug_index, = re.findall(r'^\[\s*(\d+)\] .*/virt-guard/debug\.o$', link_map, re.MULTILINE)
    require({SPIN, '_panic', '_panic_trap_to_debugger'} <= set(re.findall(rf'\[\s*{debug_index}\] (\S+)$', link_map, re.MULTILINE)),
            'panic path provider')
    require(all(sha(tree/'.cache/xnu-work/iokit/Kernel'/name) == digest for name, digest in KERNEL_INPUTS.items()),
            'platform or NVRAM handler sources changed')
    return {'profile': PROFILE, 'kernel': report['sha256'], 'guard': report['guard'], 'source': SOURCE,
            'derived': sha(dest/source.name), 'bsd_init': sha(dest/'bsd_init.o'), 'archive': parent['archive'],
            'park': sha(PARK), 'debug_source': DEBUG_SOURCE, 'derived_debug': sha(dest/'debug.c'),
            'fileset': sha(out/(PROFILE+'-fileset')/'kernel.macho'), 'control_fileset': sha(out/(BASE+'-fileset')/'kernel.macho'),
            'nvram_checkpoints': len(NVRAM), 'nvram_sources': KERNEL_INPUTS, 'removed_imports': sorted(old-new)}


def volatile_proxy(chosen):
    # Independent reconstruction of the one empty CHRP proxy; not the actual UEFI variable store.
    expected = bytearray(8192)
    for start, name, length in ((0, b'nvram', 32), (32, b'common', 2064), (2096, b'free', 6096)):
        header = struct.pack('<BBH12s', 0x70, 0, length//16, name)
        expected[start:start+16] = header
        expected[start+1] = (sum(header)-1)%255+1
    struct.pack_into('<I', expected, 16, zlib.adler32(expected[20:]))
    require(chosen['nvram-proxy-data'] == expected and all(chosen['nvram-'+key] == struct.pack('<I', value) for
            key, value in (('bank-count', 1), ('current-bank', 0), ('bank-size', 8192))), 'not the empty volatile bank')


class Monitor:
    @staticmethod
    def external(cpu):
        before, boundary, after = cpu.partition(' PC=')
        require(boundary and 'pflash_io_write virt.flash1:' in before and 'pflash_data_write_block virt.flash1:' in before
                and 'pflash_' not in after,
                'flash trace absent before XNU or flash command after entry')
        require(not any(s in cpu for s in ('virtio_blk_handle_write', 'qemu_system_shutdown_request',
                                           'qemu_system_powerdown_request')), 'FAT write or system shutdown')
        calls = re.findall(r'^arm_psci_call PSCI Call x0=0x([0-9a-f]{16}) ', before, re.MULTILINE)
        require([int(x, 16) for x in calls] == [0x80000000, 0x84000050] and len(calls) == cpu.count('arm_psci_call'),
                'unparsed or unexpected firmware or post-entry PSCI call')
        return {'pre_kernel_flash_activity': True, 'post_entry_flash_commands': 0, 'esp_write_events': 0}

    @staticmethod
    def points(guarded):
        return (*sorted(NVRAM), *PANIC, *((STOP,) if guarded else ()))

    @staticmethod
    def setup(symbols, case, *, adt):
        volatile_proxy(decode(adt)['/chosen'])
        for label, (name, offset) in RETURNS.items():
            if label == 'init_set_result' or STOP not in symbols and case == 'foreign':
                symbols[label] = symbols[name]+offset
        require(len(set(symbols.values())) == len(symbols), 'duplicated return PC')

    @staticmethod
    def returns(cpu, symbols):
        rows = pair.parse(cpu, symbols)
        lr = [int(r, 16) for r in re.findall(r'^X29=\w+ X30=(\w+)', cpu, re.MULTILINE)]
        require(len(lr) == len(rows), 'missing LR')
        expected = {SET: 'init_set_result'}
        if 'property_result' in symbols:
            expected.update({BANK_SYNC: 'bank_sync_result', SYNC: 'sync_result', WRITE: 'property_result'})
        if STOP in symbols:
            require(any(n == '_panic_trap_to_debugger' for n, _ in rows), 'deadline before fatal path')
            parks = list(re.finditer(rf'^ PC={symbols[SPIN]:016x} .*?^PSTATE=([0-9a-f]+) ', cpu, re.MULTILINE | re.DOTALL))
            require(len(parks) == 1 and int(parks[0][1], 16) & 0x3c0 == 0x3c0 and rows[-1][0] == SPIN,
                    'interrupts not masked or extra execution after park')
        for call, label in expected.items():
            i = next((idx for idx, (n, _) in enumerate(rows) if n == call), None)
            require(i is not None and lr[i] == symbols[label], 'wrong CHRP or recovery caller: '+label)

    @staticmethod
    def check(case, guarded, rows, raw, base):
        missing = case in ('foreign', 'bad-media')
        require(case in pair.CASES and (guarded or case in CONTROLS.values()), 'unexpected recovery control')
        actions = [(name, r) for name, r in rows if name in NVRAM or name == STOP or name in RETURNS]
        notes = [(name, r[0] if name.startswith('_PEHaltRestart') else None) for name, r in rows if name in PANIC]
        print('proxy actions:', [name for name, _ in actions], 'platform:', notes)
        print('results:', [(name, hex(r[0])) for name, r in actions if name in RETURNS])
        names = [n for n, _ in rows]
        initial = [UNPACK, *SET_CHAIN, 'init_set_result']
        require([n for n, _ in actions[:len(initial)]] == initial and names.index('_InitIOKit') < names.index(UNPACK) <
                names.index('init_set_result') < names.index('_img4_interface_register') and actions[len(initial)-1][1][0] == 1,
                'missing or unexpected early volatile boot-args initialization')
        def setter(group):
            a, b, guid, var, internal = [r for _, r in group]
            require(all(a[:3]) and a[:3] == b[:3] and guid[0] == a[0] and guid[2] and var[0] and
                    guid[3] == a[2] and guid[2:4] == var[2:4] and var[0] == internal[0] and var[2:4] == internal[2:4],
                    'NVRAM proxy or value changed')
            return a[0], var[0]
        provider, handler = setter(actions[1:6])
        actions = actions[len(initial):]
        if not guarded and missing:
            require([n for n, _ in actions] == [RECOVERY, WRITE, PE_INTERNAL, *SET_CHAIN, SYNC, SYNC_INTERNAL, BANK_SYNC, PACK,
                    'bank_sync_result', 'sync_result', 'property_result'], 'expected exactly one property and sync attempt')
            key, value, length = actions[1][1][:3]
            require(key >= base and value >= base and raw.startswith(REASON, key-base) and raw.startswith(VALUE, value-base) and
                    length == len(VALUE)-1 and actions[2][1][:4] == (key, 0, value, length) and
                    actions[5][1][2] == key+37, 'wrong missing-media recovery key, value or length')
            require(setter(actions[3:8]) == (provider, handler) and actions[8][1][0] == provider and
                    actions[9][1][:2] == (provider, 0) and actions[10][1][0] == actions[11][1][0] == handler and
                    [r[0] & 0xffffffff for _, r in actions[-3:]] == [0xe00002d8, 0xe00002d8, 1],
                    'expected a successful property set but kIOReturnNotReady on sync without a controller')
        elif missing:
            require([n for n, _ in actions] == [RECOVERY, STOP] and actions[1][1][:3] == (2, 0, 1), 'guard or mutation gate')
        else:
            require(not actions, 'unexpected recovery action on matched root')
        if guarded:
            require(notes == [(SPIN, None)] and names[-3:] == ['_panic', '_panic_trap_to_debugger', SPIN] and
                    rows[-3][1][0] == rows[-2][1][0] and rows[-2][1][2:6] == (0, 0, 0, 0),
                    'unexpected platform, panic I/O, restart or park path')
        elif missing:
            require(not notes, 'platform action before recovery control deadline')
        else:
            expected = [('_ml_panic_trap_to_debugger', None), ('_PEInitiatePanic', None), ('_PE_panic_hook', None),
                        ('_PEHaltRestartInternal', 7), ('_PEHaltRestart', 10), ('_PEHaltRestartInternal', 10),
                        ('_kdp_machine_reboot_type', None), ('_PEHaltRestart', 4), ('_PEHaltRestartInternal', 4),
                        ('_PE_sync_panic_buffers', None), ('_PE_sync_panic_buffers', None), ('_halt_all_cpus', None),
                        ('_PEHaltRestart', 1), ('_PEHaltRestartInternal', 1)]
            require(notes == expected and names.index('_panic_trap_to_debugger') < names.index('_ml_panic_trap_to_debugger')
                    and all(r[0] == expected_type for n, r in rows for symbol, expected_type in
                            (('_kdp_machine_reboot_type', 4), ('_halt_all_cpus', 1)) if n == symbol),
                    'no proof of original panic restart request')
        return {'guarded': guarded, 'terminal_refusal': guarded and missing, 'parked': guarded,
                'nvram_property_attempts': int(not guarded and missing), 'empty_proxy_initialization_sets': 1,
                'recovery_proxy_sync_errno': 'kIOReturnNotReady' if not guarded and missing else None,
                'attached_nvram_controller': False, 'platform_restart_requested': not guarded and not missing,
                'panic_buffer_syncs': names.count('_PE_sync_panic_buffers'),
                'panic_save_entry_observed': any(n.startswith('_PESavePanicInfo') for n, _ in notes)}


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
    parent = pair_build.audit(out)
    original = json.loads((ROOT/'evidence/pair-tcg.json').read_text())
    require(all(original[k] == v for k, v in parent.items()) and original['host'] == pair_build.host(out) and
            original['fileset'] == sha(out/(BASE+'-fileset')/'kernel.macho'), 'baseline pair audit changed')
    if args.build:
        build(out)
    report = audit(out, parent)
    if args.build and not (args.case or args.record):
        return
    runs, staged = {}, {}
    for name in ([args.case] if args.case else CASES):
        case = CONTROLS.get(name, name)
        result, stamp = pair.exercise(out, case, replay=args.replay, single=bool(args.case), guarded=name not in CONTROLS, observer=Monitor)
        baseline = json.loads((ROOT/'build'/f'pair-{case}.json').read_text())
        require(stamp['staged'].keys() == baseline['staged'].keys(), 'pair input field drift')
        changed = {k for k, v in stamp['staged'].items() if baseline['staged'][k] != v}
        require(stamp['normalized_adt'] == baseline['normalized_adt'] and (not changed if name in CONTROLS else
                changed == {'profile', 'native_sha256', 'sha256', 'entry'} and
                int(stamp['staged']['entry'], 16)+4096 == int(baseline['staged']['entry'], 16)),
                'only recovery kernel and its measured entry relocation can differ from the original pair')
        baseline_result, = (r for r in original['cases'] if r['case'] == case)
        require(set(result) == set(baseline_result) | {'recovery'} and
                all(result[k] == (pair.GUARD_PANIC if k == 'panic' and name in ('foreign', 'bad-media') else v)
                    for k, v in baseline_result.items()), 'guard changed a storage or root authentication result')
        runs[name], staged[name] = result, stamp
    if args.case:
        print(runs)
        return
    pair.controls({name: staged[name] for name in pair.CASES})
    report.update(cases=runs, scope='Isolated root recovery path in TCG. Private firmware variables; no physical NVRAM claim, '
                  'global persistence guarantee or permission to boot this kernel on hardware.')
    content = json.dumps(report, sort_keys=True, indent=2)+'\n'
    evidence = ROOT/'evidence/guard-tcg.json'
    if args.record:
        evidence.write_text(content)
    require(evidence.read_text() == content, 'recovery guard evidence drift')
    print('PASS: original missing-root recovery attempted a property write; guarded path stopped before mutation')


if __name__ == '__main__':
    main()
