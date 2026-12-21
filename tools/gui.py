"""Isolated build of the SP11 GUI/HID archive and host tests. No activation or deployment."""
import argparse
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import bootstrap
import collection
import gop
import runtime
from objects import load_target
from r0 import CACHE, CORE, SP, require, sha, toml
from sources import ALL_PINS, ROOT, check

from probe import run

PROFILE = 'gui-abi'
NAME = 'build-sp11-gui-hid.py'
DRIVERS = ('GopFramebuffer', 'AppleKeyStoreState', 'SoftwareAES')
INPUTS = ('sp11', 'core', 'sheng', 'IOHIDFamily', 'IONetworkingFamily', *DRIVERS)
FOLDER = 'build/native-legacy-display'
ARCHIVE = 'libNativeLegacyDisplay.late.a'
FIXTURES = {'legacy-display': (483, '8a11d93ae977953938294f66f2b5c0d9ad3036f4ed0a1b3bced00fc32b023880'),
            'software-aes': (285, 'b90a887071351683d819434644bc36f782a8fbc4ad5a423c720e3c3e5a1e1f10'),
            'hid-device': (334, '76c1f93423c8ca38dbdf30570de2ad602ba0e6c542852717404927ce230e3abe'),
            'net-ether': (400, '60026416c10909af0d814ad142aeb6c31c51cec029a8c46fc58b683e2745ee22'),
            'usb-xhci': (427, bootstrap.USB_XHCI_FIXTURE_SHA256)}


def inputs():
    for name in INPUTS:
        check(name)
    catalog = {x['id']: x for x in toml(CORE / 'components.toml')['component']}
    for name in DRIVERS:
        repo, revision = ALL_PINS[name]
        require(catalog[name]['revision'] == revision and catalog[name]['repository'] == 'https://github.com/'+repo+'.git',
                'component source '+name)
    kc = collection.inputs(False)[0]['kernelcache_sha256']
    fixtures = {}
    for name, (slots, expected) in FIXTURES.items():
        path = CACHE / 'sheng/scripts' / (name+'-26C5035r.json')
        value = json.loads(path.read_text())
        require(sha(path) == expected and value['kernelcache_sha256'] == kc and len(value['slots']) == slots and
                value['base_slots'] == 272 and int(value['collection_slide'], 16) == 0x1f000000000, name+' ABI fixture')
        fixtures[name] = value
    return fixtures


def host():
    folder = check('GopFramebuffer') / 'Test'
    flags = ['-O1', '-Wall', '-Wextra', '-Werror', '-UNDEBUG', '-fsanitize=address,undefined',
             '-fno-sanitize-recover=all', '-fno-omit-frame-pointer']
    env = dict(os.environ, CXX='/usr/bin/clang++', SDKROOT=run('xcrun', '--sdk', 'macosx', '--show-sdk-path').strip(),
               ASAN_OPTIONS='halt_on_error=1', UBSAN_OPTIONS='halt_on_error=1')
    tests = sorted(folder.glob('*.*'))
    require(len(tests) == 8, 'GOP test set')
    results = {}
    with tempfile.TemporaryDirectory() as temp:
        for source in tests:
            if source.name == 'check-fence-wait.py':
                results[source.name] = gop.fence(source, temp, env, flags)
                print(source.name, *results[source.name]['control'])
                continue
            if source.suffix == '.py':
                cmd = [sys.executable, '-B', source]
            else:
                binary = Path(temp)/source.stem
                compiler = ['clang', '-std=c11'] if source.suffix == '.c' else ['clang++', '-std=c++17', '-pthread']
                subprocess.run(['xcrun', *compiler, *flags, source, '-o', binary], cwd=temp, env=env, check=True, timeout=90)
                cmd = [binary]
            log = subprocess.check_output(cmd, cwd=temp, env=env, text=True, timeout=90).strip()
            if source.name == 'request-state.c':
                require(not log, 'unexpected output in assertions-only test')
            else:
                require(log.startswith('PASS'), source.name+': '+log[-250:])
            if source.name == 'test_snapshot_pin.cpp':
                require(re.search(r'frames=1499 snapshots=[1-9]\d* deferred_retires=\d+, 0 torn, 0 overlaps', log), log)
                log = '1499 frames, nonzero snapshots, 0 torn, 0 overlaps'
            results[source.name] = {'source': sha(source), 'result': log or 'assertions passed'}
            print(source.name, results[source.name]['result'])
        aks = check('AppleKeyStoreState')/'test_closed_boundary.py'
        log = subprocess.check_output([sys.executable, '-B', aks], cwd=temp, text=True, timeout=90,
                                      env=dict(env, PATH='/usr/bin:/bin:'+env['PATH'])).strip()
        require(log.startswith('PASS: closed boundary by default;'), 'KeyStore state test')
        results[aks.name] = {'source': sha(aks), 'result': log, 'hardware_protection': False}
        print(aks.name, log)
    return results


def adapt(text):
    # Only tool discovery changes. No changes to slot validation, targets, code generation, or the -Werror policy.
    original = 'Path(run(["brew", "--prefix", "llvm"], text=True).strip()) / "bin"'
    require(text.count(original) == 1, 'upstream LLVM search changed')
    return text.replace(original, 'Path(os.environ["DENALI_LLVM_BIN"])')


def assemble(out):
    tree, work = out/'tree', out/'gui'
    require(not work.is_symlink(), 'unexpected GUI workspace')
    for sub in ('scripts', 'build', 'refer', '.cache', 'drivers'):
        (work/sub).mkdir(parents=True, exist_ok=True)
    for rel in ('scripts/'+NAME, 'scripts/build-arm-driver.py', 'scripts/kernel_target.py', 'components.toml'):
        original = (SP if rel == 'scripts/'+NAME else CORE)/rel
        require(sha(tree/rel) == sha(original), 'retained script '+rel)
        shutil.copyfile(original, work/rel)
    refs = {'build/xnu': tree/'build/xnu', '.cache/xnu-work': tree/'.cache/xnu-work',
            'refer/IOHIDFamily': CACHE/'IOHIDFamily', '.cache/IONetworkingFamily-188': CACHE/'IONetworkingFamily'}
    for name in DRIVERS:
        refs['drivers/'+name] = CACHE/name
    for rel, target in refs.items():
        ref = work/rel
        if not ref.is_symlink():
            ref.symlink_to(target, target_is_directory=True)
        require(ref.is_symlink() and ref.resolve(strict=True) == target.resolve(strict=True), rel)
    require((work/'.cache/IONetworkingFamily-188/IONetworkController.h').is_file(), 'prevent upstream git fallback')
    return work


def build(work):
    env = runtime.environment()
    llvm = Path(shutil.which('llvm-objcopy') or '').resolve(strict=True)
    require(llvm.is_file() and 'LLVM version 21.1.8' in run(llvm, '--version'), 'need LLVM 21.1.8')
    env.update(DENALI_LLVM_BIN=str(llvm.parent), HOMEBREW_NO_AUTO_UPDATE='1', ZERO_AR_DATE='1')
    script = work/'scripts'/NAME
    original = script.read_text()
    base = Path(run('brew', '--prefix', 'llvm').strip())/'bin/llvm-objcopy' if shutil.which('brew') else None
    if base is None or not base.is_file():
        result = subprocess.run([sys.executable, '-B', script], cwd=work, env=env, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=300, text=True, check=False)
        (work/'baseline.log').write_text(result.stdout)
        require(result.returncode and 'FileNotFoundError:' in result.stdout and
                (str(base) if base else "'brew'") in result.stdout, 'upstream build stop: '+result.stdout[-2600:])
        print('expected: missing original Homebrew LLVM tool')
    script.write_text(adapt(original))
    result = subprocess.run([sys.executable, '-B', ROOT/'tools/gui_exec.py', script], cwd=work, env=env, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, timeout=450, text=True, check=False)
    (work/'build.log').write_text(result.stdout)
    require(not result.returncode, result.stdout[-5000:])
    print(result.stdout.strip())


def vtables(folder, fixtures):
    groups = [('legacy-display', 'NativeLegacyDisplay', ('NativeLegacyDisplay',)),
              ('software-aes', 'software-aes/NativeAES', ('NativeAES',)),
              ('hid-device', 'sp11-sam-hid/SP11SamHidDevice', ('SP11SamHidDevice', 'SP11SamTrackpadDevice')),
              ('net-ether', 'ethernet/ShengEthernet', ('ShengEthernet', 'ShengWifiInterface')),
              ('usb-xhci', 'sp11-usb-xhci/SP11UsbXhci', ('SP11UsbXhci',))]
    results, targets = {}, {}
    for key, path, classes in groups:
        fixture = fixtures[key]
        obj = folder/(path+'.late.o')
        for cls in classes:
            slots = fixture['interface_slots' if cls == 'ShengWifiInterface' else 'slots']
            table = bootstrap.object_vtable(obj, f'__ZTV{len(cls)}{cls}', len(slots))
            own = 0
            for i, ((symbol, word), (address, diversity)) in enumerate(zip(table, slots, strict=True)):
                require(word >> 48 == 0x8001 and ((word >> 32) & 0xffff) == int(diversity, 16), f'{cls} PAC slot {i}')
                local = symbol.startswith((f'__ZN{len(cls)}{cls}', f'__ZNK{len(cls)}{cls}'))
                require(address != fixture['pure_target'] or local, f'abstract slot {cls} {i}')
                own += local
                if not local:
                    targets.setdefault(key, {}).setdefault(symbol, set()).add(int(address, 16))
            results[cls] = {'slots': len(table), 'implemented': own}
    return results, targets


def binding_match(meta, slots, symbol, value):
    target = value - int(meta['collection_slide'], 16)
    if target == int(meta['pure_target'], 16):
        return False
    if symbol in meta['bindings']:
        return int(meta['bindings'][symbol], 16) == target
    return slots.get(symbol) == {target}


def bindings(folder, fixtures, slots):
    summary = {}
    for source in sorted(folder.rglob('*-addresses.S')):
        stem = source.stem.removesuffix('-addresses')
        key = {'original': 'legacy-display', 'eth': 'net-ether', 'usb': 'usb-xhci',
               'hid': 'hid-device', 'aes': 'software-aes'}[stem]
        meta = fixtures[key]
        require(stem not in summary, 'duplicate binding group')
        values = {}
        for name, address in re.findall(r'^\.set (\S+), (0x[0-9a-f]+)$', source.read_text(), re.MULTILINE):
            raw = name.removesuffix('.original')
            value = int(address, 16)
            require(raw not in values and binding_match(meta, slots[key], raw, value), f'{stem} original binding: {raw}')
            values[raw] = value
        text, addresses = bootstrap.usb_bindings(values)
        require(source.read_text() == addresses and source.with_name(stem+'-bindings.S').read_text() == text,
                f'{stem} branch or data definition')
        functions = addresses.count('.original,')
        summary[stem] = {'branches': functions, 'data': len(values)-functions}
    require({k: (v['branches'], v['data']) for k, v in summary.items()} ==
            {'original': (212, 2), 'usb': (177, 2), 'hid': (69, 2), 'eth': (215, 4), 'aes': (10, 1)}, 'binding count')
    return summary


def compilation(work, names, sdk):
    folder = work/FOLDER
    package = CACHE/'sheng/package'
    generated = [folder/'LegacyDisplayProbeSP11.cpp', folder/'SP11GuiSupport27.cpp']
    sources = [*generated, work/'drivers/GopFramebuffer/NativeLegacyDisplay.cpp',
               work/'drivers/GopFramebuffer/NativeGOPPresenter.cpp', work/'drivers/SoftwareAES/NativeAES.cpp',
               work/'drivers/AppleKeyStoreState/NativeKeyStoreEvents.cpp', SP/'drivers/sam-hid/SP11SamHidDevice.cpp',
               SP/'drivers/usb/SP11UsbXhci.cpp', SP/'drivers/usb/SP11UsbDiag.cpp', package/'KeyStoreProbe.cpp',
               package/'SoftwareAesProbe.cpp', package/'ShengEthernet.cpp']
    by_source = {p.resolve(strict=True): p.stem.removesuffix('SP11')+'.o' for p in sources}
    for rel in ('scripts/kernel_target.py', 'scripts/build-arm-driver.py', 'components.toml'):
        require(sha(work/rel) == sha(CORE/rel), rel)
    for name in DRIVERS:
        require((work/'drivers'/name).resolve() == (CACHE/name).resolve(), 'GUI source location')
    require((work/'refer/IOHIDFamily').resolve() == (CACHE/'IOHIDFamily').resolve() and
            (folder/'ethernet/include/IOKit/network').resolve() == (CACHE/'IONetworkingFamily').resolve(), 'public SDK')
    recipe = work.parent/'tree'/bootstrap.OBJ/'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'
    record = json.loads(recipe.read_text().strip().rstrip(','))
    rows = [json.loads(s) for s in (work/'build/commands.jsonl').read_text().splitlines()]
    require(len(rows) == 26, 'observed GUI invocations')
    for path in (work/'build').glob('*/compile-command.json'):
        rows.append({'cwd': record['directory'], 'args': json.loads(path.read_text())})
    objects = {}
    for row in rows:
        cmd = row['args']
        if Path(cmd[0]).name == 'llvm-objcopy':
            obj = Path(cmd[-1])
            base = obj.name.removesuffix('.late.o')
            require(row['cwd'] == str(work) and cmd[1:] == ['--remove-section=__DATA,__mod_init_func',
                    '--globalize-symbol=__GLOBAL__sub_I_'+base+'.cpp', str(obj.with_name(base+'.o')), str(obj)],
                    'late constructor recipe: '+base)
        else:
            obj = Path(cmd[cmd.index('-o')+1])
            if cmd[0] == 'xcrun':
                require(row['cwd'] == str(work) and cmd == ['xcrun', 'clang', '-target', load_target().TRIPLE,
                        '-isysroot', sdk, '-c', str(obj.with_suffix('.S')), '-o', str(obj)], 'assembler recipe')
            else:
                source = Path(cmd[2]).resolve(strict=True)
                require(row['cwd'] == record['directory'] and cmd[0] == record['arguments'][0] and cmd[1] == '-xc++' and
                        {'-mkernel', '-fapple-kext', '-c', '-Werror', 'XNU_TARGET_OS_OSX',
                         '--target=arm64e-apple-ios27.0.0'} <= set(cmd) and
                        by_source.pop(source, None) == obj.name, 'GUI C++ source: '+obj.name)
        require(obj.is_file() and obj.resolve().is_relative_to(work/'build') and obj.name not in objects, 'GUI output')
        objects[obj.name] = obj
    require(not by_source and set(objects) == set(names) | {n.replace('.late.o', '.o') for n in names}, 'GUI graph')
    require(all('__mod_init_func' in run('xcrun', 'otool', '-l', objects[n.replace('.late.o', '.o')])
                for n in names if n.endswith('.late.o')), 'constructor source section')
    return {p.name: sha(p) for p in [*sources, folder/'OriginalLegacyFramebufferABI.h']}


def archive(work, dest, fixtures, rebuild):
    folder = work/FOLDER
    original = folder/ARCHIVE
    report = json.loads((folder/'build-report.json').read_text())
    require(report['archive_sha256'] == sha(original) and report['kernelcache_sha256'] ==
            fixtures['legacy-display']['kernelcache_sha256'] and (work/'scripts'/NAME).read_text() ==
            adapt((SP/'scripts'/NAME).read_text()), 'GUI input or upstream archive drift')
    require(len(report['source_sha256']) == 4 and all(sha(work/k) == v for k,v in report['source_sha256'].items()),
            'GUI driver sources')
    slots, symbols = vtables(folder, fixtures)
    require(report['owned_legacy_slots'] == slots['NativeLegacyDisplay']['implemented'] == 31 and
            report['aes_slots'] == 285 and report['hid_slots'] == 334, 'GUI vtable result')
    targets = bindings(folder, fixtures, symbols)
    names = [s for s in run('xcrun', 'ar', 't', original).splitlines() if s.endswith('.o')]
    expected = {'NativeLegacyDisplay.late.o', 'LegacyDisplayProbe.o', 'SP11GuiSupport27.o', 'NativeGOPPresenter.late.o',
                'KeyStoreProbe.o', 'NativeKeyStoreEvents.late.o', 'NativeAES.late.o', 'SoftwareAesProbe.o',
                'SP11SamHidDevice.late.o', 'ShengEthernet.late.o', 'SP11UsbXhci.late.o', 'SP11UsbDiag.o'}
    asm = {f'{stem}-{part}.o' for stem in targets for part in ('addresses', 'bindings')}
    require(len(names) == 22 and set(names) == expected | asm, 'full GUI+HID membership')
    sdk = run('xcrun', '--sdk', 'iphoneos', '--show-sdk-path').strip()
    target = load_target()
    sources = compilation(work, names, sdk)
    members = []
    for name in names:
        matches = list((work/'build').rglob(name))
        require(len(matches) == 1, name+' path')
        member = matches[0]
        raw = member.read_bytes()
        require(raw == subprocess.check_output(['xcrun', 'ar', 'p', original, name], timeout=30), name+' upstream bytes')
        if name in asm:
            # The upstream assembler does not pass -mkernel. Reassemble, never edit CPU subtype bytes.
            require(struct.unpack_from('<I', raw, 8)[0] == 0x80000002, name+' baseline ABI')
            if rebuild:
                subprocess.run(['xcrun', 'clang', '-target', target.TRIPLE, '-mkernel', '-isysroot', sdk, '-c',
                                member.with_suffix('.S'), '-o', dest/name], check=True, timeout=45)
            member = dest/name
            new = member.read_bytes()
            require(raw[:8]+raw[12:] == new[:8]+new[12:], name+' assembly drift beyond ABI field')
        if name.endswith('.late.o'):
            require('__GLOBAL__sub_I_'+name.split('.')[0]+'.cpp' in bootstrap.defined_symbols(member) and
                    '__mod_init_func' not in run('xcrun', 'otool', '-l', member), name+' class registration')
        actual = member.read_bytes()
        target.check_object(actual, name)
        require(struct.unpack_from('<I', actual, 8)[0] == 0xc0000002, name+' kernel ABI')
        members.append(member)
    product = dest/ARCHIVE
    if rebuild:
        product.unlink(missing_ok=True)
        subprocess.run(['xcrun', 'ar', 'rcs', product, *members], timeout=90, check=True,
                       env=dict(os.environ, ZERO_AR_DATE='1'))
    require([s for s in run('xcrun', 'ar', 't', product).splitlines() if s.endswith('.o')] == names and
            all(m.read_bytes() == subprocess.check_output(['xcrun', 'ar', 'p', product, m.name], timeout=30)
                for m in members), 'kernel GUI archive member mismatch')
    log = (work/'build.log').read_text()
    require('mixture of arm64e ABIs' in log and 'SP11 GUI+HID PASS:' in log, 'missing mixed ABI control')
    return {'upstream_archive': sha(original), 'arm64e_kernel_archive': sha(product), 'members': names,
            'reassembled': sorted(asm), 'vtables': slots, 'bindings': targets, 'sources': sources,
            'probe_sign_conversion_warnings': log.count('[-Wsign-conversion]')}


# These optional board fallbacks are not a GPU, Bluetooth stack, or proof of fence completion.
FALLBACKS = ('_native_adreno_arm_display_watch', '_native_adreno_disarm_display_watch', '_native_adreno_fences',
             '_native_adreno_fences_detail', '_native_adreno_register_display_wake', '_native_adreno_surface_fence',
             '_native_gpu_trace_enabled', '_native_gpu_trace_record', '_sheng_bluetooth_probe')


def weak_imports(payload):
    require(len(payload) >= 28, 'short chain header')
    version, start, imports, pool, count, fmt, encoding = struct.unpack_from('<7I', payload)
    require((version, fmt, encoding) == (0, 1, 0) and 28 <= start < imports <= pool < len(payload) and
            count <= len(FALLBACKS) and imports+4*count == pool, 'unexpected fixup header')
    names = []
    for i in range(count):
        record, = struct.unpack_from('<I', payload, imports+i*4)
        offset = pool+(record >> 9)
        require(record & 0x1ff == 0xfd and pool < offset < len(payload) and payload[offset-1] == 0,
                'not a local weak-definition lookup')
        names.append(payload[offset:payload.index(b'\0', offset)].decode('ascii'))
    require(not names or tuple(names) == FALLBACKS, 'unexpected optional board providers')
    return tuple(names)


def providers(kernel, weak):
    data = kernel.read_bytes()
    chains = [(pos, length) for cmd, pos, length in collection.commands(data, 0, 2) if cmd == 0x80000034]
    require(len(chains) == 1 and chains[0][1] == 16, 'expected one fixup header')
    off, size = struct.unpack_from('<II', data, chains[0][0]+8)
    require(off+size <= len(data) and weak_imports(data[off:off+size]) == (FALLBACKS if weak else ()),
            'GUI chained imports')
    symbols = run('xcrun', 'nm', '-m', kernel).splitlines()
    defined = {s.split()[-1] for s in symbols if ' weak external ' in s}
    require(defined.intersection(FALLBACKS) == (set(FALLBACKS) if weak else set()), 'unexpected fallback strength')
    link_map = kernel.with_suffix('.map').read_bytes().decode(errors='replace')
    index, = re.findall(r'^\[ *(\d+)\] [^\n]*/libNativeLegacyDisplay\.late\.a\(SP11GuiSupport27.o\)$',
                        link_map, re.MULTILINE)
    mapped = set(re.findall(r'^0x[\dA-Fa-f]+\s+0x[\dA-Fa-f]+\s+\[ *'+index+r'\] (\S+)$', link_map, re.MULTILINE))
    require(set(FALLBACKS) <= mapped, 'unexpected source for optional hooks')
    return defined


def link_kernel(tree, kernel, args, rebuild):
    dest = kernel.parent
    if rebuild:
        (dest/'link.argv.json').write_text(json.dumps(args, indent=2))
        with (dest/'link.log').open('w') as log:
            # ld embeds each object's mtime in its N_OSO record and derives LC_UUID from those bytes.
            status = subprocess.run(args, cwd=tree, check=False, timeout=180, stdout=log, stderr=subprocess.STDOUT,
                                    env=dict(os.environ, ZERO_AR_DATE='1'))
        require(not status.returncode, (dest/'link.log').read_text()[-2600:])
        seal = tree/'scripts/seal-source-crypto-kernel.py'
        require(sha(seal) == sha(CORE/'scripts'/seal.name), 'sealer drift')
        subprocess.run([sys.executable, '-B', seal, kernel], env=runtime.environment(), cwd=tree, check=True, timeout=120)
    require(json.loads((dest/'link.argv.json').read_text()) == args and 'linking arm64e file' not in
            (dest/'link.log').read_text(), 'mixed ABI link or recipe drift')
    verified = bootstrap.verify_kernel(kernel, PROFILE)
    if rebuild:
        (dest/'verified.json').write_text(json.dumps(verified, indent=2)+'\n')
    require(json.loads((dest/'verified.json').read_text()) == verified, 'GUI linked kernel drift')
    return verified


def link(out, rebuild):
    tree, dest = out/'tree', out/PROFILE
    base = tree/bootstrap.OBJ
    kernel = dest/'mach.development.bcm2837'
    files = [Path(s) for s in (base/'link.filelist').read_text().splitlines()]
    bsd = base/'bsd/DEVELOPMENT/bsd_init.o'
    record = json.loads(bsd.with_suffix('.o.json').read_text().strip().rstrip(','))
    cmd = record['arguments'].copy()
    require(cmd.count('XNU_NATIVE_LEGACY_DISPLAY=0') == cmd.count('-o') == 1 and
            not set(cmd).intersection(('-MD', '-MJ', '-MMD', '-MF')) and
            Path(record['directory']) / cmd[cmd.index('-o')+1] == bsd, 'original BSD configuration')
    cmd[cmd.index('XNU_NATIVE_LEGACY_DISPLAY=0')] = 'XNU_NATIVE_LEGACY_DISPLAY=1'
    obj = dest/'bsd_init.o'
    cmd[cmd.index('-o')+1] = str(obj)
    if rebuild:
        (dest/'bsd_init.argv.json').write_text(json.dumps(cmd, indent=2))
        subprocess.run(cmd, cwd=record['directory'], timeout=120, check=True)
        (dest/'link.filelist').write_text(''.join(f'{obj if p == bsd else p}\n' for p in files))
    hooks = {'_native_legacy_display_probe', '_native_legacy_display_late_probe'}
    require(json.loads((dest/'bsd_init.argv.json').read_text()) == cmd and
            hooks <= set(run('xcrun', 'nm', '-uj', obj).splitlines()) and
            not hooks.intersection(run('xcrun', 'nm', '-uj', bsd).splitlines()), 'display calls in bsd_init')
    args = bootstrap.link_argv(tree, files, kernel, PROFILE)
    # Weak references in this kernel link still require real providers. Reproduce the GUI-only failure.
    missing = ['_native_ufs_dpu_map', '_native_ufs_dpu_state']
    for original in (True, False):
        baseline = dest/('mixed.log' if original else 'gui-only.log')
        trial = list(args)
        if original:
            trial[trial.index('-Wl,-force_load,'+str(dest/ARCHIVE))] = '-Wl,-force_load,'+str(out/'gui'/FOLDER/ARCHIVE)
        if rebuild:
            with baseline.open('w') as log:
                status = subprocess.run(trial, cwd=tree, check=False, timeout=180, stdout=log, stderr=subprocess.STDOUT)
            require(status.returncode != 0, 'unexpected standalone GUI link')
        errors = baseline.read_text()
        require(re.findall(r'^  "([^"]+)", referenced from:', errors, re.MULTILINE) == missing and
                'symbol(s) not found for architecture arm64e.kernel' in errors and
                ('linking arm64e file' in errors) == original, 'GUI-only baseline')
    storage = out/'storage-runtime/build/sheng-source-storage/libShengSourceStorage.a'
    require(sha(storage) == json.loads((ROOT/'evidence/storage-runtime.json').read_text())['archive']['archive_sha256']
            and set(missing) <= bootstrap.defined_symbols(storage), 'storage archive DPU exports')
    args.append('-Wl,-force_load,' + str(storage))
    weak = dest/'weak'/kernel.name
    weak.parent.mkdir(exist_ok=True)
    weak_args = list(args)
    weak_args[weak_args.index(str(kernel))] = str(weak)
    weak_args[weak_args.index('-Wl,-map,'+str(kernel.with_suffix('.map')))] = '-Wl,-map,'+str(weak.with_suffix('.map'))
    control = link_kernel(tree, weak, weak_args, rebuild)
    before = providers(weak, True)
    log = weak.parent/'prelink.log'
    local = dest/'local-fallbacks.txt'
    if rebuild:
        command = collection.prelink_args(tree, weak, *collection.inputs(False))
        with tempfile.TemporaryDirectory(dir=dest) as tmp, log.open('w') as stream:
            output = Path(tmp)/'kernel.macho'
            result = subprocess.run([*command, '--output', output], cwd=tree, timeout=420, check=False,
                                    stdout=stream, stderr=subprocess.STDOUT)
            require(result.returncode and not output.exists(), 'unexpected weak prelink result')
        local.write_text('\n'.join(FALLBACKS)+'\n')
    require(log.read_text().strip().endswith('ValueError: Chained fixup imports are not supported') and
            tuple(local.read_text().splitlines()) == FALLBACKS, 'weak prelink control or fallback list')
    # This ABI-only profile has no live Adreno or Bluetooth provider; bind only local definitions at link time.
    args.append('-Wl,-force_symbols_not_weak_list,'+str(local))
    verified = link_kernel(tree, kernel, args, rebuild)
    after = providers(kernel, False)
    require(before == after.union(FALLBACKS) and 'weak_list is deprecated' in (dest/'link.log').read_text(),
            'unexpected linker fallback changes')
    print('linked', PROFILE, verified['sha256'])
    require('libShengSourceStorage.a' in verified['linked_archives'] and
            {*missing, '_sp11NvmeRootWrite4k', '_native_source_storage_start'} <= bootstrap.defined_symbols(kernel) and
            '_native_source_storage_start' not in run('xcrun', 'nm', '-uj', obj).splitlines(), 'storage provenance')
    return {'kernel': verified['sha256'], 'display_calls': sorted(hooks), 'gui_only_missing': missing,
            'zero_ar_date': True,
            'weak_kernel': control['sha256'], 'weak_prelink_failure': 'Chained fixup imports are not supported',
            'local_fallbacks': FALLBACKS, 'weak_list_deprecated': True, 'chained_imports': 0,
            'storage_provider': sha(storage), 'storage_callsite': False, 'write_capable': True,
            'warnings': (dest/'link.log').read_text().count('warning:')}


def gates(out, folder):
    info = json.loads((folder/'kernel.json').read_text())
    families = {'com.apple.iokit.'+s for s in ('IOMobileGraphicsFamily', 'IOHIDFamily', 'IOCryptoAcceleratorFamily',
                                                'IONetworkingFamily', 'IOSurface', 'IOUSBHostFamily')}
    families.update(('com.apple.driver.usb.AppleUSBXHCI', 'com.apple.driver.AppleMultitouchDriver'))
    require(families <= set(info['closure']) and info['loadable'] is info['runtime_qualified'] is False,
            'GUI provider or runtime scope')
    bsd = (out/'tree/.cache/xnu-work/bsd/kern/bsd_init.c').read_text()
    probe = (out/'gui'/FOLDER/'LegacyDisplayProbeSP11.cpp').read_text()
    support = (out/'gui'/FOLDER/'SP11GuiSupport27.cpp').read_text()
    key = (CACHE/'sheng/package/KeyStoreProbe.cpp').read_text()
    hid = (SP/'drivers/sam-hid/SP11SamHidDevice.cpp').read_text()
    require(bsd.index('"offline-mobile-graphics-load"') < bsd.index('"com.apple.iokit.IOMobileGraphicsFamily"') <
            bsd.index('"offline-legacy-register"') < bsd.index('native_legacy_display_probe();') <
            bsd.index('native_mobile_graphics_load_probe();') < bsd.index('IOKitBSDInit();') <
            bsd.index('native_legacy_display_late_probe();') and
            'phase==2 || phase==3 || phase==4' in probe and 'if(started && phase==4)' in probe and
            probe.index('if (sheng_software_aes_probe) sheng_software_aes_probe();') < probe.index('native_keystore_probe();') <
            probe.index('if (sheng_keyboard_probe) sheng_keyboard_probe();') < probe.index('display=pendingLegacyDisplay;') <
            probe.index('native_legacy_surface_status=OSKextLoadKextWithIdentifier('), 'early/late display gates')
    require('void sheng_keyboard_probe(void) { sp11_sam_hid_device_probe(); }' in support and
            'PE_parse_boot_argn("sp11-sam-hid"' in hid and 'sp11_sam_register_hid_sink(&sink);' in hid and
            'PE_parse_boot_argn("aks"' in key and 'getProperty("unique-chip-id")' in key, 'SAM or AKS gates')
    return {'providers': sorted(families), 'display_phase_to_retain': 4, 'board_probes': 'not executed',
            'sam_uses_opt_in': True, 'device_id_source': '/chosen/unique-chip-id', 'sep_protection': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('workspace', type=Path)
    parser.add_argument('--host', action='store_true')
    parser.add_argument('--build', action='store_true')
    parser.add_argument('--record', action='store_true')
    args = parser.parse_args()
    if args.host:
        require(not args.build and not args.record, 'host-only checks cannot record the board archive')
        check('sp11')
        host()
        return
    fixtures = inputs()
    out = args.workspace.resolve(strict=True)/'out'
    if args.build:
        build(assemble(out))
    dest = out/PROFILE
    dest.mkdir(exist_ok=True)
    summary = archive(out/'gui', dest, fixtures, args.build)
    print('archive:', summary['arm64e_kernel_archive'], summary['vtables'])
    summary['link'] = link(out, args.build)
    spec, kc = collection.inputs(False)
    if args.build:
        collection.build(out, PROFILE, spec, kc)
    folder = out/(PROFILE+'-fileset')
    report = collection.verify(out, PROFILE, folder, spec)
    require(json.loads((folder/'verified.json').read_text()) == report, 'GUI fileset drift')
    print('verified', report['sha256'], report['branches'], 'original branches')
    summary.update(host=host(), revisions={name: ALL_PINS[name][1] for name in INPUTS},
                   fixtures={k: v[1] for k, v in FIXTURES.items()}, gates=gates(out, folder),
                   fileset={k: report[k] for k in ('bytes', 'sha256', 'members', 'closure', 'missing', 'stubbed',
                                                  'branches', 'trust_sha256')},
                   script=sha(SP/'scripts'/NAME), adapted_script=sha(out/'gui/scripts'/NAME),
                   scope='static ABI only; contains storage writes and optional board fallbacks; do not boot',
                   loadable=False, runtime_qualified=False, booted=False)
    content = json.dumps(summary, indent=2, sort_keys=True)+'\n'
    require(not re.search('/(Users|home|private|nix|tmp)/', content), 'unexpected local path')
    path = ROOT/'evidence/gui-abi.json'
    if args.record:
        path.write_text(content)
    require(path.read_text() == content, 'GUI evidence drift')
    print('PASS: GUI archive, final link, prelink, host controls; no board execution')


if __name__ == '__main__':
    main()
