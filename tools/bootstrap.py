"""Build XNU compile records and board archives in a clean Xcode workspace. No deployment."""
import argparse
import functools
import json
import os
import re
import shlex
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from headers import isolate, prepare
from linked import verify_kernel
from objects import load_target
from r0 import CACHE, CORE, SP, context, require, sha
from sources import OPTIONAL, PINS, ROOT, check

from probe import run

OBJ = 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837'
RECORDS = ('osfmk/DEVELOPMENT/startup.o', 'osfmk/DEVELOPMENT/prng_random.o', 'iokit/DEVELOPMENT/IOPlatformExpert.cpo',
           'iokit/DEVELOPMENT/IOService.cpo', 'bsd/DEVELOPMENT/kern_exec.o')
MISSING = {'_corecrypto_kext_start', '_native_exit_trace', '_native_owner_root_accepted',
           '_native_owner_root_mount_device', '_sheng_pmgr_run'}
REVISION = OPTIONAL['corecrypto-2023'][1]
RECIPES = [('build-arm-driver.py', 'ArmDTPlatform'), ('build-arm-driver.py', 'ArmCpu'),
           ('build-libpthread-kernel.py',), ('build-sp11-stage1-stubs.py',),
           ('build-sp11-stage2-drivers.py',), ('build-sp11-stage3-drivers.py',)]
ARCHIVES = ('armcpu/libArmCpu.a', 'armdt-platform/libArmDTPlatform.a', 'corecrypto-2023/libcorecrypto_kernel_noasm.a',
           'corecrypto-2023/libcorecrypto_kernel_noasm-namespaced.a', 'libpthread-kernel/libpthread_kernel.a',
           'sheng-platform-power/libShengPlatformPower.a', 'sp11-stage1-stubs/libSP11Stage1Stubs.a',
           'sp11-stage2/libSP11Nvme.a', 'sp11-stage2/libSP11SamHid.a', 'sp11-stage3/libSP11Adreno.a',
           'sp11-stage3/libSP11BtUart.a', 'sp11-stage3/libSP11Display.a', 'sp11-stage3/libSP11Wifi.a')
LINK_EXTRA = ('-Wl,-force_load,{tree}/build/sp11-stage1-stubs/libSP11Stage1Stubs.a',
              '-Wl,-force_load,{tree}/build/sp11-stage2/libSP11Nvme.a',
              '-Wl,-force_load,{tree}/build/sp11-stage2/libSP11SamHid.a',
              '-Wl,-force_load,{tree}/build/sp11-stage3/libSP11Display.a',
              '-Wl,-force_load,{tree}/build/sp11-stage3/libSP11Adreno.a',
              '-Wl,-force_load,{tree}/build/sp11-stage3/libSP11BtUart.a',
              '-Wl,-force_load,{tree}/build/sp11-stage3/libSP11Wifi.a')
# Only the collection ABI experiment can reference these absolute targets. C2 never links them.
USB_XHCI_FIXTURE_SHA256 = 'c6d7ad3855b213b794b11f5a6efc4922cc957cf6285e000ad69dac7ab661946b'
USB_EXTRA = tuple('-Wl,-force_load,{tree}/build/sp11-stage3/libSP11Usb' + name + '.a'
                  for name in ('Diag', 'Xhci', 'XhciBindings'))


def toolchain():
    for tool in ('cmake', 'ninja', 'make', 'unifdef'):
        require(shutil.which(tool), f'{tool} not on PATH')
    print(run('/usr/bin/xcodebuild', '-version'))
    subprocess.run(['/usr/bin/xcodebuild', '-checkFirstLaunchStatus'], check=True, timeout=45)
    for sdk in ('macosx', 'iphoneos'):
        print(sdk, run('xcrun', '--sdk', sdk, '--show-sdk-version'),
              run('xcrun', '--sdk', sdk, '--show-sdk-build-version'))
    for name in ('clang', 'clang++', 'ld', 'iig', 'migcom', 'ar', 'libtool'):
        path = Path(run('xcrun', '--sdk', 'iphoneos', '--find', name))
        require(path.is_file() and os.access(path, os.X_OK), name)
    print(run('xcrun', 'clang', '--version').splitlines()[0], run('xcrun', 'iig', '--version'))


def configure(ctx, env):
    from unixnu import config, kernel, profiles
    paths = [profiles.resolve_path(ctx, name) for name in ctx.board['kernel']['config_fragments']]
    paths.append(ctx.device / 'configs' / ctx.board['kernel']['defconfig'])
    ctx.config_path = ctx.work / '.config'
    ctx.config_path.write_text('\n'.join(p.read_text().rstrip() + '\n' for p in paths))
    ctx.need_config = functools.partial(config.Context.need_config, ctx)
    expected = json.loads((ROOT / 'evidence/r0.json').read_text())['stages']
    require(sha(ctx.config_path) == expected['config_sha256'] and ctx.need_config() == expected['options'], 'config drift')
    env.update(kernel.xnu_env(ctx))
    generated = ctx.tree / 'build/generated'
    generated.mkdir()
    env.update(UNIXNU_GENERATED_DIR=str(generated), UNIXNU_DEVICE=str(ctx.device), JOBS='8')
    expect = {'UNIXNU_XNU_ARCH': 'arm64e', 'UNIXNU_IOS_VERSION': '27.0', 'UNIXNU_XNU_TARGET': 'macosx',
              'XNU_KERNEL_CHAINED_FIXUPS': '1', 'XNU_CRYPTO_BOOTSTRAP': 'source', 'XNU_BOOTSTRAP': '1',
              'UNIXNU_LIBPTHREAD_COMMIT': PINS['libpthread'][1]}
    for key, value in expect.items():
        require(env.get(key) == value, key)
    for name in ('build-xnu-4k-baseline.sh', 'build-firehose.sh'):
        require(sha(ctx.tree / 'scripts' / name) == sha(CORE / 'scripts' / name), name)
    print('config', sha(ctx.config_path), 'XNU_BOOTSTRAP=1 chained-fixups=1')


def inspect(tree):
    base = tree / OBJ
    target = load_target()

    def record_source(data):
        """Return (source, arguments, source token): XNU records use absolute paths; Xcode's
        compile-command.json records use paths relative to `directory`.  Preserve the raw token
        instead of rejecting a valid relative record."""
        source = Path(data['directory']) / data['file']
        arguments = data['arguments']
        # Xcode writes the source relative to `directory`, while XNU writes it absolutely.  The
        # actual token is the first argv entry that resolves to that file (normally argv[2], after
        # compiler and `-xc`/`-xc++`).  Accept exactly one such token, absolute or relative.
        resolved = source.resolve()
        tokens = [x for x in arguments if (Path(x) if x.startswith('/') else Path(data['directory']) / x).resolve() == resolved]
        return source, arguments, tokens[0] if len(tokens) == 1 else ''

    archive = tree / '.cache/fakeroot/usr/local/lib/kernel/libfirehose_kernel.a'
    require(run('xcrun', 'lipo', '-archs', archive) == 'arm64e', 'firehose arch')
    require('firehose_buffer.o' in run('xcrun', 'ar', 't', archive).splitlines(), 'firehose member')
    print('firehose arm64e firehose_buffer.o')
    files = [Path(line) for line in (base / 'link.filelist').read_text().splitlines()]
    require(files and len(files) == len(set(files)), 'empty or duplicate filelist')
    linked = set(files)
    records = set()
    for obj in files:
        require(obj.resolve().is_relative_to(base) and obj.is_file(), str(obj))
        target.check_object(obj.read_bytes(), obj.name)
    # compile_commands.json is a clangd command database, not XNU's compile-record schema: some
    # entries are relative to `directory`, source and output may be relative, and its target is
    # written `-target arm64e-apple-ios27.0.0`.  Compile records use absolute source/output and
    # `--target=...`.  Audit each kind against its own contract rather than rejecting valid records.
    for path in sorted(base.rglob('*.json')):
        if path.name == 'project.json':
            continue
        obj = path.with_suffix('')
        data = json.loads(path.read_text().strip().rstrip(','))
        directory = Path(data['directory'])
        args = data['arguments']
        require('--target=' in ' '.join(args), path.name)
        source, arguments, source_token = record_source(data)
        assembler = args[1] == '-xassembler-with-cpp'
        if assembler:
            # XNU preprocesses 28 .s inputs to a temporary .s and then assembles that .s to the
            # final .o.  The JSON records the first clang invocation, not the second assembler.
            require(obj in linked and args[1] == '-xassembler-with-cpp' and source.suffix == '.s', path.name)
            require(source.is_file() and arguments.count(source_token) == 1, path.name)
            require(args.count('-o') == args.count('-c') == 1 and
                    arguments[arguments.index('-o') + 1] == data['output'], path.name)
        else:
            output = Path(data['output'])
            require(output.suffix in ('.o', '.cpo') and (obj.parent == directory or
                    (output.is_absolute() and output.parent == base)), path.name)
            require(source.is_file() and source.stem == output.stem and
                    arguments.count(source_token) == 1, path.name)
            require(obj.parent == directory and args[1] in ('-xc', '-xc++'), path.name)
            require(args.count('-o') == args.count('-c') == 1 and args[args.index('-o') + 1] == data['output'], path.name)
        require(args.count('-MMD') + args.count('-MD') == 0 and '--target=' + target.TRIPLE + '.0' in args, path.name)
        target.check_object(obj.read_bytes(), obj.name)
        records.add(obj)
    # XNU emits 1092 compile records. 1088 are direct link members; four are libsa/version
    # auxiliary objects linked through libkern/libsa's archives rather than link.filelist.
    require(len(records) == 1092 and len({x.name for x in records}) == len(records), 'duplicate compile records')
    require(len(linked) == 1088 and len(records - linked) == 4, 'auxiliary record set')
    print('records:', len(records), 'compile records;', len(linked), 'direct link members;',
          len(records - linked), 'auxiliary objects', flush=True)
    auxiliary = [path.with_suffix('') for path in sorted(base.rglob('*.json')) if path.with_suffix('') not in linked]
    require(len(auxiliary) == 4 and len({x.name for x in auxiliary}) == 4, 'auxiliary objects')
    for name in RECORDS:
        data = json.loads((base / (name + '.json')).read_text().strip().rstrip(','))
        args = data['arguments']
        require('XNU_TARGET_OS_OSX' in args, name)
        print('record', name, target.TRIPLE, (base / name).stat().st_size, 'bytes')
    print('link.filelist', len(files), 'records', len(list(base.rglob('*.o.json'))), len(list(base.rglob('*.cpo.json'))))
    return files, linked


def first_pass(tree, env):
    log = tree.parent / 'bootstrap.log'
    with log.open('w') as f:
        result = subprocess.run(['/bin/bash', 'scripts/build-xnu-4k-baseline.sh'], cwd=tree, env=env,
                                stdout=f, stderr=subprocess.STDOUT, timeout=1800, check=False)
    text = log.read_text()
    print(text[-3200:])
    missing = re.findall(r'^  "([^"]+)", referenced from:', text, re.MULTILINE)
    require(result.returncode == 2 and set(missing) == MISSING and len(missing) == len(MISSING)
            and 'ld: symbol(s) not found for architecture arm64e.kernel' in text, 'unexpected bootstrap failure')
    print('expected bootstrap link failure:', *sorted(missing))
    return inspect(tree)


def link_argv(tree, files, output, profile):
    """Replay MakeInc.kernel and the non-bootstrap archive order of build-xnu-4k-baseline.sh."""
    base = tree / OBJ
    flags = (base / '.LDFLAGS').read_bytes().replace(b'\0', b' ').decode()
    arguments = shlex.split(flags)
    require(sum(str(tree) in x for x in arguments) == 4 and arguments.pop() == '-lcc_kext', 'link flags')
    require(len(files) == len(set(files)) == 1088 and
            files == list(map(Path, (base / 'link.filelist').read_text().splitlines())), 'link filelist')
    records = {path.with_suffix('') for path in base.rglob('*.json')}
    auxiliaries = [base / name for name in ('lastkerneldataconst.o', 'lastkernelconstructor.o',
                                            'nonlto.o', 'version.o')]
    require(records == set(files).union(auxiliaries) and all(x.is_file() for x in records), 'object graph')
    probes = {'virt-ro': 'libDenaliVirtRo.a', 'virt-root': 'libDenaliVirtRoot.a', 'virt-data': 'libDenaliVirtData.a',
              'virt-gop': 'libDenaliVirtGop.a', 'virt-hid': 'libDenaliVirtHid.a', 'virt-system': 'libDenaliVirtSystem.a',
              'virt-apfs': 'libDenaliVirtApfs.a', 'virt-commit': 'libDenaliVirtCommit.a',
              'virt-app': 'libDenaliVirtApp.a', 'virt-pair': 'libDenaliVirtPair.a', 'virt-guard': 'libDenaliVirtPair.a',
              'virt-triad': 'libDenaliVirtTriad.a'}
    selected = (LINK_EXTRA[:1] if profile == 'c2' or profile in probes else
                {'baseline': LINK_EXTRA, 'collection-abi': LINK_EXTRA + USB_EXTRA, 'gui-abi': LINK_EXTRA}[profile])
    filelist = base / 'link.filelist'
    force = ['armdt-platform/libArmDTPlatform.a', 'armcpu/libArmCpu.a', 'libpthread-kernel/libpthread_kernel.a']
    if profile in ('c2', 'gui-abi') or profile in probes:
        filelist = output.parent / 'link.filelist'
        names = ['bsd_init.o', 'kern_exec.o'] if profile in ('virt-apfs', 'virt-commit', 'virt-app', 'virt-system') else ['bsd_init.o']
        substitutions = {base / 'bsd/DEVELOPMENT' / n: output.parent / n for n in names}
        if profile in ('virt-guard', 'virt-triad'):
            substitutions[base/'iokit/DEVELOPMENT/IOKitBSDInit.cpo'] = output.parent/'IOKitBSDInit.cpo'
            substitutions[base/'osfmk/DEVELOPMENT/debug.o'] = output.parent/'debug.o'
        require(substitutions.keys() <= set(files) and all(p.is_file() for p in substitutions.values()) and
                list(map(Path, filelist.read_text().splitlines())) == [substitutions.get(x, x) for x in files],
                'derived BSD member set')
    if profile in ('baseline', 'collection-abi', 'gui-abi'):
        force.append('sheng-platform-power/libShengPlatformPower.a')
    force = ['-Wl,-force_load,' + str(tree / 'build' / name) for name in force]
    force.extend(flag.format(tree=tree) for flag in selected)
    if profile in probes:
        force.append('-Wl,-force_load,' + str(output.parent / probes[profile]))
    if profile == 'gui-abi':
        # GUI includes its own XHCI, diagnostics and original-provider bindings; do not load them twice.
        force.append('-Wl,-force_load,' + str(output.parent / 'libNativeLegacyDisplay.late.a'))
    require(len(force) == len(set(force)) and all(Path(f.split(',', 2)[2]).is_file() for f in force),
            'missing or duplicated force-load archives')
    provider_archive = tree / 'build/corecrypto-2023/libcorecrypto_kernel_noasm-namespaced.a'
    require(provider_archive.is_file() and (tree / '.cache/fakeroot/usr/local/lib/kernel/libfirehose_kernel.a').is_file(),
            'source provider/firehose')
    return [*arguments, '-filelist', str(filelist), *map(str, auxiliaries), '-o', str(output),
            '-Wl,-map,' + str(output.with_suffix('.map')), '-lcc_kext', '-lfirehose_kernel', str(provider_archive), *force]


def archives(tree, env):
    for script, *args in RECIPES:
        print('component', script, *args, flush=True)
        subprocess.run([sys.executable, '-B', tree / 'scripts' / script, *args], cwd=tree, env=env,
                       check=True, timeout=240)
    produced = sorted(p.relative_to(tree / 'build').as_posix() for p in (tree / 'build').glob('*/*.a'))
    expected = sorted(ARCHIVES)
    if produced != expected:
        print('archive diff', {'extra': sorted(set(produced) - set(expected)),
                               'missing': sorted(set(expected) - set(produced))}, flush=True)
    require(produced == expected, 'archive set')
    for relative in ARCHIVES:
        path = tree / 'build' / relative
        print('archive', relative, run('xcrun', 'lipo', '-archs', path), path.stat().st_size, flush=True)
    for name in ('libcorecrypto_kernel_noasm.a', 'libcorecrypto_kernel_noasm-namespaced.a'):
        path = tree / 'build/corecrypto-2023' / name
        require(path.is_file(), 'provider archive retained')
        print('provider archive', path.name, run('xcrun', 'lipo', '-archs', path), path.stat().st_size, flush=True)


def provider(tree, env):
    # Follow the same checked refer/ layout as the other upstream source trees. No local commits.
    source = check('corecrypto-2023')
    reference = tree / 'refer/corecrypto-2023'
    if not reference.exists():
        reference.symlink_to(source, target_is_directory=True)
    script = tree / 'scripts/build-corecrypto-14.py'
    require(reference.resolve() == source.resolve() and sha(script) == sha(CORE / 'scripts' / script.name)
            and f"REVISION = '{REVISION}'" in script.read_text(), 'provider inputs')
    output = tree / 'build/corecrypto-2023'
    for suffix, options in (('', []), ('-namespaced', ['--namespace'])):
        subprocess.run([sys.executable, '-B', script, *options], cwd=tree, env=env, timeout=600, check=True)
        report = json.loads((output / f'build-report{suffix}.json').read_text())
        archive = output / f'libcorecrypto_kernel_noasm{suffix}.a'
        require(report['failures'] == 0 and report['compiled_sources'] == 529 ==
                report['object_architecture_and_deployment_audited'] and report['source_revision'] == REVISION and
                report['archive_sha256'] == sha(archive) and report['assembly_enabled'] is False and
                report['namespace_isolated'] == bool(suffix), 'provider objects')
        survey = json.loads((output / f'link-survey{suffix}.json').read_text())
        if suffix:
            require(not survey['missing_kernel_names'] and not survey['duplicate_kernel_names'], 'provider link survey')
        print('provider', archive.name, REVISION, report['compiled_sources'], sha(archive), flush=True)
    check('corecrypto-2023')


def defined_symbols(path):
    return set(run('xcrun', 'nm', '-arch', 'arm64e', '-g', '-U', '-j', path).splitlines())


def object_vtable(path, name, count):
    data = path.read_bytes()
    magic, cpu, subtype, filetype, commands, sizeofcmds = struct.unpack_from('<6I', data)
    require((magic, cpu, subtype & 0xffffff, filetype) == (0xFEEDFACF, 0x100000C, 2, 1)
            and commands and 32 + sizeofcmds <= len(data), 'arm64e Mach-O object')
    position = 32
    sections = []
    symoff = symcount = strtab = strsize = 0
    for _ in range(commands):
        command, size = struct.unpack_from('<II', data, position)
        require(8 <= size <= 32 + sizeofcmds - position, 'Mach-O command size')
        if command == 2:
            require(size == 24 and not symoff, 'Mach-O LC_SYMTAB')
            symoff, symcount, strtab, strsize = struct.unpack_from('<4I', data, position + 8)
        if command == 0x19:
            section_count, = struct.unpack_from('<I', data, position + 64)
            require(size == 72 + section_count * 80, 'Mach-O section count')
            for index in range(section_count):
                offset = position + 72 + 80 * index
                section_va, length, fileoff = struct.unpack_from('<QQI', data, offset + 32)
                sections.append((section_va, length, fileoff, offset))
        position += size
    require(position == 32 + sizeofcmds and symcount and position <= symoff and
            symoff + 16 * symcount <= strtab and strtab + strsize <= len(data),
            'Mach-O symtab bounds')
    names = []
    for index in range(symcount):
        symbol, kind, _type, _section, _value = struct.unpack_from('<IBBHQ', data, symoff + index * 16)
        require(symbol < strsize, f'Mach-O string index {symbol} outside string table')
        start = strtab + symbol
        end = data.index(b'\0', start, strtab + strsize)
        names.append((data[start:end].decode(errors='replace'), kind, _value))
    matches = [value for symbol, kind, value in names if symbol == name and kind & 0x0e == 0x0e]
    require(len(matches) == 1, f'expected one definition of {name}, found {len(matches)}')
    address, = matches
    entries = {}
    for section_va, length, fileoff, command_offset in sections:
        if not section_va <= address < section_va + length:
            continue
        require(address + 16 + count * 8 <= section_va + length and fileoff + length <= len(data), 'vtable bounds')
        relocation_offset, relocation_count = struct.unpack_from('<II', data, command_offset + 56)
        require(relocation_offset + 8 * relocation_count <= len(data), 'relocation table bounds')
        for index in range(relocation_count):
            offset, value = struct.unpack_from('<II', data, relocation_offset + index * 8)
            if value >> 24 == 0xbe:  # ARM64_RELOC_AUTHENTICATED_POINTER, external, 8-byte, not PC-relative
                sym = value & 0xffffff
                require(sym < symcount and offset + 8 <= length and section_va + offset not in entries,
                        'invalid authenticated relocation')
                entries[section_va + offset] = names[sym][0], struct.unpack_from('<Q', data, fileoff + offset)[0]
    keys = [address + 16 + index * 8 for index in range(count)]
    require(all(key in entries for key in keys), f'incomplete {name} vtable')
    return [entries[key] for key in keys]


def xhci_targets(fixture, vtable, imports):
    slide = int(fixture['collection_slide'], 16)
    bindings = {name: int(value, 16) + slide for name, value in fixture['bindings'].items()}
    kernel_text = range(*(int(value, 16) for value in fixture['kernel_text']))
    for index, ((name, word), (target, diversity)) in enumerate(zip(vtable, fixture['slots'], strict=True)):
        require(word >> 48 == 0x8001 and (word >> 32) & 0xffff == int(diversity, 16),
                f'USB XHCI PAC mismatch at slot {index}: {name}')
        address = int(target, 16)
        if '12AppleUSBXHCI' in name:
            require(bindings.setdefault(name, address + slide) == address + slide, f'conflicting target: {name}')
        elif not name.startswith(('__ZN11SP11UsbXhci', '__ZNK11SP11UsbXhci')):
            require(index < fixture['base_slots'] and address in kernel_text, f'unexpected base slot {index}: {name}')
    # The upstream emitter also declares the base-class vtable although this object doesn't import it.
    require(len(imports) == 178 and set(bindings) == imports | {'__ZTV12AppleUSBXHCI'},
            f'USB XHCI coverage: {len(imports)} imports, missing {sorted(imports - bindings.keys())[:8]}')
    return bindings


def usb_bindings(bindings):
    text = '.text\n.p2align 2\n'
    addresses = ''
    for name, address in sorted(bindings.items()):
        if name.endswith('10gMetaClassE') or name.startswith('__ZTV'):
            addresses += f'.globl {name}\n.set {name}, {address:#x}\n'
        else:
            addresses += f'.globl {name}.original\n.set {name}.original, {address:#x}\n'
            text += f'.globl {name}\n{name}:\n bti c\n b {name}.original\n'
    return text, addresses


def link_contract(tree):
    base = tree / OBJ
    flags = (base / '.LDFLAGS').read_bytes().replace(b'\x00', b' ').decode().rstrip()
    require(flags.count(str(tree)) == 4, 'link flag path')
    require(flags.count('-lcc_kext') == 1, 'link crypto library')
    extra = tree.parent / '.config'
    match = re.search(r'^CONFIG_XNU_EXTRA_LD_ARCHIVES="([^"]+)"$', extra.read_text(), re.MULTILINE)
    require(match, 'extra archive config')
    configured = shlex.split(match[1])
    require(tuple(configured) == LINK_EXTRA, 'selected force-load order')
    members = run('xcrun', 'ar', 't', tree / 'build/armcpu/libArmCpu.a').splitlines()
    require([m for m in members if m.endswith('.o')] == ['ArmCpu.o'], 'ArmCpu member')
    require(len(list(base.rglob('*.json'))) == 1092, 'compile record count')
    print('link contract', sha(base / '.LDFLAGS'), 'archives', len(ARCHIVES), 'board extras', len(configured))


def source_crypto_kernel(tree, env, files, device):
    """Link C2 separately from the collection-only XHCI experiment. Never modify the PMGR hook."""
    base = tree / OBJ
    link_contract(tree)
    usb_fixture = CACHE / 'sheng/scripts/usb-xhci-26C5035r.json'
    usb_source = device / 'drivers/usb/SP11UsbXhci.cpp'
    usb_dir = tree / 'build/native-legacy-display/sp11-usb-xhci'
    usb_object = usb_dir / 'SP11UsbXhci.o'
    usb_archive = tree / 'build/sp11-stage3/libSP11UsbXhci.a'
    diag_archive = tree / 'build/sp11-stage3/libSP11UsbDiag.a'
    hook = tree / 'build/sheng-platform-power/sp11_pmgr_hook.cpp'
    require('if (sp11_usb_service_attach)' in hook.read_text(), 'expected original board hook')

    def build_idle_processor():
        source = tree / '.cache/xnu-work/osfmk/kern/processor.c'
        require('sheng_cpu_idle_mach(int cpu)' not in source.read_text(), 'idle hook source revision')
        patch = SP / 'patches/xnu-12377/sp11-cpu-idle-recount.patch'
        print('applying pinned SP11 idle-time export', sha(patch), flush=True)
        subprocess.run(['/usr/bin/git', '-C', str(tree / '.cache/xnu-work'), 'apply', str(patch)], check=True)
        require('sheng_cpu_idle_mach(int cpu)' in source.read_text(), 'idle hook source')
        record = json.loads((base / 'osfmk/DEVELOPMENT/processor.o.json').read_text().strip().rstrip(','))
        directory = base / 'osfmk/DEVELOPMENT'
        processor_object = directory / record['output']
        require(record['file'] == str(tree / '.cache/xnu-work/osfmk/kern/processor.c') and
                Path(record['directory']) == directory and processor_object.is_file(), 'processor object recipe')
        subprocess.run(record['arguments'], cwd=record['directory'], check=True, timeout=180)
        names = run('xcrun', 'nm', '-g', '-U', '-j', processor_object).splitlines()
        require('_sheng_cpu_idle_mach' in names, 'processor object hook')
        require([Path(line) for line in (base / 'link.filelist').read_text().splitlines()] == files,
                'link member list changed')
        print('processor object', processor_object, processor_object.stat().st_size, sha(processor_object), flush=True)

    def build_c2(directory):
        # Separate recipe and filelist: no opt-in board services, no storage or external ABI.
        original = base / 'bsd/DEVELOPMENT/bsd_init.o'
        recipe = json.loads(original.with_suffix('.o.json').read_text().strip().rstrip(','))
        command = recipe['arguments'].copy()
        key = 'XNU_SHENG_PMGR=1'
        require(command.count(key) == 1 and command[command.index(key) - 1] == '-D' and
                Path(recipe['directory']) / recipe['output'] == original and files.count(original) == 1 and
                command[command.index('-o') + 1] == recipe['output'], 'C2 bsd_init recipe')
        command[command.index(key)] = 'XNU_SHENG_PMGR=0'
        alt = directory / original.name
        command[command.index('-o') + 1] = str(alt)
        (directory / 'bsd_init.argv.json').write_text(json.dumps(command))
        subprocess.run(command, cwd=recipe['directory'], check=True, timeout=180)
        require('_sheng_pmgr_run' not in run('xcrun', 'nm', '-uj', alt).splitlines(), 'C2 PMGR reference')
        (directory / 'link.filelist').write_text(''.join(f'{alt if f == original else f}\n' for f in files))

    def build_usb_service():
        """Build and audit the one board source that supplies the missing XHCI service."""
        fixture = json.loads(usb_fixture.read_text())
        require(sha(usb_fixture) == USB_XHCI_FIXTURE_SHA256 and
                fixture['kernelcache_sha256'] == 'd1003b5143ffd88439b4d45b6017f587171cfe6855660bed05370a2ea5db9fe9' and
                fixture.get('build', '26C5035r') == '26C5035r' and len(fixture['slots']) == 427,
                'USB XHCI ABI fixture')
        slots = [(int(target, 16), int(diversity, 16)) for target, diversity in fixture['slots']]
        methods = {int(key): value for key, value in fixture['methods'].items()}
        macros = ({int(key): value for key, value in fixture['macros'].items()}
                  if 'macros' in fixture else {188: 'XHCI_DESIRED_POWER', 315: 'XHCI_READ64', 317: 'XHCI_WRITE64'})
        if 420 in methods and slots[420][1] == 0xCF44:
            methods[420] = {'name': 'opaque420_7631', 'returns': 'void', 'parameters': 'void *,uint32_t,uint32_t'}
            macros[420] = 'XHCI_WRITE32'
        usb_dir.mkdir(parents=True, exist_ok=True)
        header = ['// Generated from reviewed AppleUSBXHCI ABI fixture; opaque private storage only.',
                  '#pragma once', '#include <IOKit/IOService.h>']
        header += [f'#define {macro} {methods[index]["name"]}' for index, macro in macros.items()]
        header += [f'''class AppleUSBXHCI : public IOService {{
 OSDeclareAbstractStructors(AppleUSBXHCI)
 unsigned char originalPrivate[{fixture["instance_size"]}-sizeof(IOService)];
public:
 void free() override;
 bool init(OSDictionary *properties=nullptr) override;
 IOReturn setProperties(OSObject *) override;
 bool didTerminate(IOService *,IOOptionBits,bool *) override;
 void systemWillShutdown(IOOptionBits) override;
 void registerService(IOOptionBits options=0) override;
 bool start(IOService *) override;
 void stop(IOService *) override;
 bool open(IOService *,IOOptionBits options=0,void *arg=nullptr) override;
 void close(IOService *,IOOptionBits options=0) override;
 bool handleOpen(IOService *,IOOptionBits,void *) override;
 void handleClose(IOService *,IOOptionBits) override;
 bool handleIsOpen(const IOService *) const override;
 bool terminate(IOOptionBits options=0) override;
 bool matchPropertyTable(OSDictionary *,SInt32 *) override;
 bool attach(IOService *) override;
 IOWorkLoop *getWorkLoop() const override;
 IOReturn message(UInt32,IOService *,void *arg=nullptr) override;
 void PMstop() override;
 IOReturn setPowerState(unsigned long,IOService *) override;
 unsigned long maxCapabilityForDomainState(IOPMPowerFlags) override;
 unsigned long initialPowerStateForDomainState(IOPMPowerFlags) override;
 IOReturn powerStateWillChangeTo(IOPMPowerFlags,unsigned long,IOService *) override;
 IOReturn powerStateDidChangeTo(IOPMPowerFlags,unsigned long,IOService *) override;
''']
        base_slots = int(fixture.get('base_slots', 168))
        header += [f' virtual {methods[index]["returns"]} {methods[index]["name"]}({methods[index]["parameters"]});'
                   for index in range(base_slots, len(slots))]
        header += [(f'}};\nstatic_assert(sizeof(AppleUSBXHCI)=={fixture["instance_size"]},'
                    '"Original AppleUSBXHCI instance size");')]
        abi_header = usb_dir / 'OriginalUsbXhciABI.h'
        abi_header.write_text('\n'.join(header) + '\n')
        require(usb_source.is_file() and abi_header.is_file(), 'USB XHCI inputs')
        recipe = json.loads((base / 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json').read_text().strip().rstrip(','))
        command = []
        index = 0
        arguments = recipe['arguments']
        while index < len(arguments):
            token = arguments[index]
            if token == recipe['file']:
                command.append(str(usb_source))
            elif token == '-o':
                command.extend(['-o', str(usb_object)])
                index += 1
            elif token in ('-MF', '-MT', '-MJ') or (
                    token == '-Xclang' and index + 1 < len(arguments) and
                    arguments[index + 1].startswith('-W')):
                index += 1
            elif not token.startswith('-W'):
                command.append(token)
            index += 1
        command += ['-Wall', '-Wextra', '-Werror', '-Wno-unused-parameter',
                    '-Wno-unnecessary-virtual-specifier', '-Wno-c99-designator',
                    '-Wno-reorder-init-list', '-Wno-deprecated-enum-enum-conversion',
                    '-I', str(tree / '.cache/xnu-work/osfmk'), '-I', str(usb_dir),
                    '-I', str(device / 'include'), '-I', str(device / 'drivers/usb')]
        require(command.count(str(usb_source)) == 1 and command.count(str(usb_object)) == 1,
                'USB XHCI rewritten recipe')
        subprocess.run(command, cwd=recipe['directory'], check=True, timeout=300)
        require('_sp11_usb_service_attach' in defined_symbols(usb_object), 'USB XHCI service object')
        usb_archive.unlink(missing_ok=True)
        subprocess.run(['xcrun', 'ar', 'rcs', str(usb_archive), str(usb_object)], check=True, timeout=120)
        members = [member for member in run('xcrun', 'ar', 't', usb_archive).split()
                   if not member.startswith('__.SYMDEF') and member != 'SORTED']
        require(members == ['SP11UsbXhci.o'], f'USB XHCI archive members {members!r}')
        imports = {s for s in run('xcrun', 'nm', '-uj', usb_object).splitlines() if '12AppleUSBXHCI' in s}
        vtable = object_vtable(usb_object, '__ZTV11SP11UsbXhci', len(slots))
        bindings = xhci_targets(fixture, vtable, imports)
        print('XHCI slots', len(slots), 'imports', len(imports), 'targets', len(bindings), flush=True)
        source_text, address_text = usb_bindings(bindings)
        (usb_dir / 'usb-bindings.S').write_text(source_text)
        (usb_dir / 'usb-addresses.S').write_text(address_text)
        sdk = run('xcrun', '--sdk', 'iphoneos', '--show-sdk-path')
        for stem in ('usb-bindings', 'usb-addresses'):
            source = usb_dir / f'{stem}.S'
            output = usb_dir / f'{stem}.o'
            subprocess.run(['xcrun', 'clang', '-target', 'arm64e-apple-ios27.0', '-isysroot', sdk,
                            '-c', str(source), '-o', str(output)], check=True, timeout=120)
        bind_symbols = defined_symbols(usb_dir / 'usb-bindings.o') | defined_symbols(usb_dir / 'usb-addresses.o')
        require(set(bindings) <= bind_symbols,
                f'USB XHCI binding definitions missing={sorted(set(bindings) - bind_symbols)[:8]}')
        bind_archive = tree / 'build/sp11-stage3/libSP11UsbXhciBindings.a'
        bind_archive.unlink(missing_ok=True)
        subprocess.run(['xcrun', 'ar', 'rcs', str(bind_archive), str(usb_dir / 'usb-bindings.o'),
                        str(usb_dir / 'usb-addresses.o')], check=True, timeout=120)
        bind_members = [member for member in run('xcrun', 'ar', 't', bind_archive).split()
                        if not member.startswith('__.SYMDEF') and member != 'SORTED']
        require(bind_members == ['usb-bindings.o', 'usb-addresses.o'], f'USB binding members {bind_members!r}')
        print('USB XHCI bindings', len(bindings), bind_archive, bind_archive.stat().st_size, sha(bind_archive),
              flush=True)
        build_usb_diag(recipe)
        print('USB XHCI service', usb_source, usb_source.stat().st_size, sha(usb_source),
              'fixture', usb_fixture, sha(usb_fixture), 'abi', abi_header, sha(abi_header),
              'object', usb_object.stat().st_size, sha(usb_object), 'archive', usb_archive.stat().st_size,
              sha(usb_archive), flush=True)

    def build_armcpu():
        archive = tree / 'build/armcpu/libArmCpu.a'
        require(archive.is_file(), 'ArmCpu archive')
        names = run('xcrun', 'nm', '-arch', 'arm64e', '-m', archive).splitlines()
        exports = {line.split()[-1] for line in names if ' (__TEXT,__text) external _' in line}
        require({'_armcpu_spi_attach', '_armcpu_spi_mask'} <= exports, 'ArmCpu SPI exports')
        print('ArmCpu SPI selection', archive, archive.stat().st_size, sha(archive),
              sorted({'_armcpu_spi_attach', '_armcpu_spi_mask'}), flush=True)


    def build_usb_diag(recipe):
        diag_source = device / 'drivers/usb/SP11UsbDiag.cpp'
        diag_object = usb_dir / 'SP11UsbDiag.o'
        diag_command = []
        index = 0
        arguments = recipe['arguments']
        while index < len(arguments):
            token = arguments[index]
            if token == recipe['file']:
                diag_command.append(str(diag_source))
            elif token == '-o':
                diag_command.extend(['-o', str(diag_object)])
                index += 1
            elif token in ('-MF', '-MT', '-MJ') or (
                    token == '-Xclang' and index + 1 < len(arguments) and
                    arguments[index + 1].startswith('-W')):
                index += 1
            elif not token.startswith('-W'):
                diag_command.append(token)
            index += 1
        diag_command += ['-Wall', '-Wextra', '-Werror', '-Wno-unused-parameter',
                         '-Wno-unnecessary-virtual-specifier', '-Wno-c99-designator',
                         '-Wno-reorder-init-list', '-Wno-deprecated-enum-enum-conversion',
                         '-I', str(tree / '.cache/xnu-work/osfmk'), '-I', str(usb_dir),
                         '-I', str(device / 'include'), '-I', str(device / 'drivers/usb')]
        require(diag_command.count(str(diag_source)) == 1 and diag_command.count(str(diag_object)) == 1,
                'USB XHCI diag rewritten recipe')
        subprocess.run(diag_command, cwd=recipe['directory'], check=True, timeout=300)
        diag_names = run('xcrun', 'nm', '-arch', 'arm64e', '-m', diag_object).splitlines()
        diag_exports = {line.split()[-1] for line in diag_names
                        if ' (__TEXT,__text) external _' in line}
        required_diag = {'_sp11_usb_probe_smb2360_repeaters', '_sp11_usb_run_raw_xhci_selftest',
                         '_sp11_usb_setup_coherent_smmu', '_sp11_usb_smmu_read_fsr'}
        require(required_diag <= diag_exports,
                f'USB XHCI diag exports {sorted(diag_exports)} missing={sorted(required_diag - diag_exports)}')
        diag_archive.unlink(missing_ok=True)
        subprocess.run(['xcrun', 'ar', 'rcs', str(diag_archive), str(diag_object)], check=True, timeout=120)
        diag_members = [member for member in run('xcrun', 'ar', 't', diag_archive).split()
                        if not member.startswith('__.SYMDEF') and member != 'SORTED']
        require(diag_members == ['SP11UsbDiag.o'], f'USB XHCI diag archive members {diag_members!r}')
        print('USB XHCI diag', diag_source, diag_source.stat().st_size, sha(diag_source),
              'object', diag_object.stat().st_size, sha(diag_object), 'archive', diag_archive.stat().st_size,
              sha(diag_archive), flush=True)

    def link(profile):
        directory = tree.parent / profile
        directory.mkdir(exist_ok=True)
        if profile == 'c2':
            build_c2(directory)
        output = directory / 'mach.development.bcm2837'
        arguments = link_argv(tree, files, output, profile)
        (directory / 'link.argv.json').write_text(json.dumps(arguments, indent=2))
        log = directory / 'link.log'
        with log.open('w') as stream:
            result = subprocess.run(arguments, cwd=tree, env=env, stdout=stream,
                                    stderr=subprocess.STDOUT, timeout=600, check=False)
        text = log.read_text()
        if profile == 'baseline':
            missing = set(re.findall(r'^  "([^"]+)", referenced from:', text, re.MULTILINE))
            print('board baseline missing', sorted(missing), flush=True)
            require(result.returncode == 1 and missing == {'_sheng_cpu_idle_mach', '_sp11_usb_service_attach'}
                    and 'libShengPlatformPower.a[2](sp11_pmgr_hook.o)' in text, text[-2000:])
            return
        require(result.returncode == 0 and output.is_file(), text[-2500:])
        before = sha(output)
        subprocess.run([sys.executable, '-B', tree / 'scripts/seal-source-crypto-kernel.py', output],
                       cwd=tree, env=env, timeout=120, check=True)
        report = verify_kernel(output, profile)
        report['unsealed_sha256'] = before
        report['force_load'] = [Path(x.split(',', 2)[2]).name for x in arguments if x.startswith('-Wl,-force_load,')]
        (directory / 'verified.json').write_text(json.dumps(report, indent=2) + '\n')
        print(profile, output, before, '->', sha(output), flush=True)

    build_armcpu()
    link('baseline')
    build_idle_processor()
    link('c2')
    build_usb_service()
    link('collection-abi')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--keep', action='store_true', help='keep the private work tree for inspection')
    args = parser.parse_args()
    require(shutil.disk_usage('/private/tmp').free > 10 * 2**30, 'less than 10 GiB free; stop')
    tmp = Path(tempfile.mkdtemp(prefix='denali-', dir='/private/tmp'))
    print('workspace', tmp, flush=True)
    try:
        isolate(tmp)
        toolchain()
        ctx = context(tmp)
        env = prepare(ctx)
        configure(ctx, env)
        files, _ = first_pass(ctx.tree, env)
        provider(ctx.tree, env)
        archives(ctx.tree, env)
        source_crypto_kernel(ctx.tree, env, files, ctx.device)
        print('PASS: 1092 records, 1088 direct members, sealed C2 and collection-ABI links; '
              'collection targets are not loaded; no payload or deployment')
    finally:
        if not args.keep:
            shutil.rmtree(tmp)
        for name in (*PINS, 'corecrypto-2023'):
            check(name)


if __name__ == '__main__':
    main()
