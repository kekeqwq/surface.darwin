"""Optional compile probes against installhdrs. Never create or impersonate XNU build records."""
import re
import shlex
import shutil
import subprocess

from objects import load_target
from r0 import CACHE, CORE, SP, YOGA, require, sha
from sources import git

SERVICES = ('sam-hid/SP11SamBus', 'nvme/SP11NvmeService', 'display/SP11DisplayService', 'gpu/SP11AdrenoService',
            'cpufreq/SP11CpuFreqService', 'bluetooth/SP11BtService', 'wifi/SP11WifiService')


def arm_check(cc, args, source, slots, xnu):
    # Check the real array dimensions in the very same translation unit, not an independent model.
    assertions = [f'#include "{source}"', 'static_assert(MAX_CPUS == 12 && MAX_CPU_CLUSTERS == 3);',
                  'static_assert(kIpiSpiBase == 1008);']
    for array in ('armcpu_core_timer', 'armcpu_core_sgi', 'armcpu_smp_step', 'armcpu_smp_sys', 'gCore', 'gPending'):
        assertions.append(f'static_assert(sizeof({array}) / sizeof({array}[0]) == {slots});')
    # These two macros are local to a .c file, not exported header APIs. Exercise their exact patched text.
    lines = (xnu / 'osfmk/arm64/machine_routines.c').read_text().splitlines()
    assertions.extend(['#include <arm64/proc_reg.h>', 'static_assert(ARM_PGBYTES == 4096);'])
    for name in ('MPIDR_CPU_ID', 'MPIDR_CLUSTER_ID'):
        [definition] = [line for line in lines if line.startswith('#define ' + name + '(')]
        assertions.append(definition)
    for cluster in range(3):
        for core in range(4):
            aff = (cluster << 16) | (core << 8)
            assertions.append(f'static_assert(MPIDR_CPU_ID({aff}) == {core} && MPIDR_CLUSTER_ID({aff}) == {cluster});')
    subprocess.run([cc, *args, '-x', 'c++', '-fsyntax-only', '-'], input='\n'.join(assertions) + '\n',
                   text=True, check=True, timeout=30)
    print(f'ArmCpu: XNU 4 KiB, 12 CPUs, 3 clusters; driver {slots} slots; SPI base 1008 (NOT approved)')


def check_deps(path, work):
    # Resolve even the symlink targets. The target compilation must not pick up host SDK headers.
    text = path.read_text().replace('\\\n', ' ')
    files = shlex.split(text.split(':', 1)[1])
    require(files, 'empty dependency file')
    for name in files:
        item = (path.parent / name).resolve(strict=True)
        require(item.is_relative_to(work) or item.is_relative_to(CACHE), f'unexpected include: {item}')


def io_flags(xnu):
    # Only the definitions needed for this source probe. This is NOT a full MakeInc.def expansion.
    master = (xnu / 'config/MASTER').read_text()
    [limit] = re.findall(r'^options\s+(CONFIG_MAX_THREADS=\d+)\s', master, re.MULTILINE)
    require(limit == 'CONFIG_MAX_THREADS=500', limit)
    return ['-D' + limit, '-DDRIVER_PRIVATE', '-DDRIVERKIT_PRIVATE=1', '-DIOMATCHDEBUG=1', '-DIOALLOCDEBUG=1',
            '-DPRIVATE_WIFI_ONLY=1', '-DIOASSERT=1', '-DDEVELOPMENT=1']


def build(ctx):
    target = load_target()
    cc = subprocess.check_output(['/usr/bin/xcrun', '--find', 'clang'], text=True).strip()
    root = ctx.tree
    fake, xnu = root / '.cache/fakeroot', root / '.cache/xnu-work'
    framework = fake / 'System/Library/Frameworks/Kernel.framework/Versions/A'
    exported = root / 'build/xnu/obj/EXPORT_HDRS'
    out = ctx.work / 'isolated-objects'
    out.mkdir()
    common = ['-target', target.TRIPLE, '-Os', '-mkernel', '-nostdinc', '-DKERNEL=1', '-Wno-packed',
              f'-ffile-prefix-map={ctx.work}=work', f'-ffile-prefix-map={CACHE}=r0']
    # The standalone, non-Xcode style of build-firehose.sh; no inherited host SDK include paths.
    c = ['-std=gnu11', '-DDISPATCH_USE_DTRACE=0', '-DOS_ATOMIC_CONFIG_MEMORY_ORDER_DEPENDENCY=1',
         '-DOS_ATOMIC_CONFIG_STARVATION_FREE_ONLY=0', '-I', CACHE / 'libdispatch']
    cpp = ['-std=gnu++20', '-DAPPLE=1', '-DKERNEL_PRIVATE=1', '-DXNU_KERNEL_PRIVATE=1', '-DIOKIT_KERNEL_PRIVATE=1',
           '-DARM64_BOARD_CONFIG_BCM2837', '-DXNU_TARGET_OS_OSX=1', '-DPRIVATE=1', '-D__MACHO__=1',
           '-fapple-kext', '-fno-exceptions', '-fno-rtti', '-Wall', '-Wextra', '-Werror', '-Wno-unused-parameter',
           '-Wno-c99-designator', '-Wno-reorder-init-list', '-Wno-deprecated-enum-enum-conversion',
           '-Wno-deprecated-anon-enum-enum-conversion', '-Wno-unnecessary-virtual-specifier',
           '-I', SP / 'include', '-I', xnu / 'iokit']
    for name in ('iokit', 'libkern', 'pexpert', 'osfmk', 'bsd', 'security', 'libsa'):
        cpp.extend(['-I', exported / name])
    cpp.extend(['-I', xnu / 'osfmk'])
    includes = []
    for directory in (framework / 'PrivateHeaders', framework / 'Headers', fake / 'usr/local/include/os',
                      fake / 'usr/local/include/firehose', fake / 'usr/include', fake / 'usr/local/include',
                      xnu / 'EXTERNAL_HEADERS', CORE / 'scripts/linux'):
        includes.extend(['-I', directory])
    rel = 'patches/armcpu/hamoa-12-cpu.patch'
    patch = CACHE / 'yoga' / rel
    require(sha(patch) == YOGA[rel], rel)
    alt = out / 'candidate'
    shutil.copytree(CACHE / 'ArmCpu', alt, ignore=shutil.ignore_patterns('.git'))
    git(alt, 'apply', str(patch))
    kernel = xnu / 'iokit/Kernel'
    sources = [kernel / 'IOPlatformExpert.cpp', kernel / 'IOService.cpp', kernel / 'IODeviceTreeSupport.cpp',
               CACHE / 'libdispatch/src/firehose/firehose_buffer.c', CACHE / 'ArmDTPlatform/ArmDTPlatform.cpp',
               *(SP / 'drivers' / (unit + '.cpp') for unit in SERVICES), CACHE / 'ArmCpu/ArmCpu.cpp', alt / 'ArmCpu.cpp']
    hashes = {}
    for source in sources:
        args = common + (c if source.suffix == '.c' else cpp) + includes
        if source.parent == kernel:
            args.remove('-Werror')  # the baseline defaults to XNU_BUILD_WERROR=0; retain diagnostics
            args.extend(io_flags(xnu))
        label = 'ArmCpu-12' if source.parent == alt else source.stem
        obj = out / (label + '.o')
        if source.name == 'ArmCpu.cpp':
            arm_check(cc, args, source, 12 if source.parent == alt else 8, xnu)
        dep = obj.with_suffix('.d')
        for _ in range(2):
            obj.unlink(missing_ok=True)
            dep.unlink(missing_ok=True)
            subprocess.run([cc, *args, '-MD', '-MF', dep, '-c', source, '-o', obj], cwd=out, check=True, timeout=30)
            check_deps(dep, ctx.work)
            target.check_object(obj.read_bytes(), label)
            digest = sha(obj)
            require(hashes.setdefault(label, digest) == digest, label)
        print('object', label, hashes[label])
    require(hashes['ArmCpu'] != hashes['ArmCpu-12'], 'unchanged ArmCpu object')
    print(f'PASS: {len(sources)} repeatable {target.TRIPLE} isolated objects; no XNU record, link or deployment')
