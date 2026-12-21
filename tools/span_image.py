"""Fixed C2 fileset, EFI and single-vCPU TCG inputs for observing a fragmented memory span."""
import hashlib
import json
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
from pathlib import Path

import adt
import c2
import collection
import guard
import lease
import lease_trace
from r0 import CORE, require, sha, toml
from sources import ROOT, check

import probe

CASES = {'ramfb': (True, 64), 'headless': (False, 64), 'one-slot': (True, 1), 'dirty-slot': (True, 64)}
ARGS = c2.ARGS+' memory-outside=0 outside-bs=0 payload-disk-outside=0 outside-splash-tail=0'
PAGE, MIB = 4096, 1 << 20
BANK, END = 0x40000000, 0x80000000
PA, VA, ENTRY = 0x48004000, 0xfffffff007004000, 0x4cb97488
SIZE = 864*MIB
KERNEL = 136*MIB
BOOT = PA+KERNEL
TREE = BOOT+PAGE
TRUST, TRUST_SIZE = TREE+4*PAGE, 451264
TOP = (TRUST+TRUST_SIZE+16383) & -16384
HEAD = TOP-PA+max(SIZE//64, 32*MIB)
VIDEO = (0x7c7a0000, 1, 3200, 800, 600, 32)
LOADER = {True: 0x7fb7d000, False: 0x7fb85000}
APP = {True: 0x7c454000, False: 0x7c754000}
EFI = {'UniXNU': '33ea3f5bb7a8707b00ad229c766c6bcd839633885d535574185a8bfd5c1db2ac',
       'DarwinBoot': 'd06cc12f902e6a9e92683d8d22ff51634c3cc9d87db3411ac1a770adad650352'}
QEMU = '9f230475f901fd2c1fe8d7cf2dd4b00bb909cfd256219efd702b35860a0f304d'  # Mac Darwin build
QEMU_LINUX = '89ecad9f7c040c0115198c5b51abee796798c2e1be3d115331037effdaf5e14e'  # Surface Linux build (nixpkgs qemu 11.1.2)
GLIB = Path('/nix/store/8jrdkfar64cnwpdy05g44lh999wfpzmv-glib-2.90.1')
DEV = Path('/nix/store/pzjdsvz3xn2gscfd8gz3wsvhrx95f1a3-glib-2.90.1-dev')
PLUGIN = ROOT/'probe/span.c'
FILESET = '41ca64aa4822c0bfaa77c27bdee2003fb91fe081a41fba475f90e62a0ce0e13b'
CACHE = '002db2e6ee9000c891bad43247bfa9c55ad6d3b2ee62e6c0b9e1965e78926da6'
ADT = 'UniXNU/Payloads/kernel.macho.adt'
INPUTS = {'ramfb': '5b2c6e1fbe2e424172117578ff4ed10772e96b20fab5486c2f5c8f9389cd3aaf',
          'one-slot': 'f5cc91604dba3a739969acd7f0395290336a5c746dd4f6118f734f8a2322ae58',
          'dirty-slot': '22933b48cbca5b981028c8bee3ce7c81e62864281076dad0eca14f864c02fa06'}
INPUTS['headless'] = INPUTS['ramfb']
EXTRA = ('_vm_page_bootstrap', '_pmap_startup', '_pmap_init', '_ml_adopt_outside_memory', '_arm_vm_outside_range',
         '_pmap_adopt_outside_page', '_ml_static_mfree', '_vm_page_create_canonical', '_vm_page_free_queue_enter_list',
         '_vm_page_create', '_ml_static_mfree.cold.2', '_vm_page_free_list', '_initialize_ram_ranges')
GLOBALS = ('gDramBase', 'gDramSize', 'gPhysBase', 'gPhysSize', 'gVirtBase', 'real_phys_size', 'first_avail_phys',
           'avail_start', 'avail_end', 'arm_vm_excluded_table_pa', 'arm_vm_excluded_count', 'arm_vm_excluded_size',
           'arm_vm_excluded_table', 'arm_vm_outside_count', 'arm_vm_outside_base', 'arm_vm_outside_end', 'arm_vm_outside_va',
           'page_shift', 'mem_size', 'mem_actual', 'max_mem_actual', 'sane_size', 'max_mem', 'first_avail', 'avail_page_count',
           'vm_pages', 'vm_pages_first_pnum', 'vm_pages_count', 'vm_page_excluded_pages', 'vm_page_pages',
           'armcpu_registered', 'armcpu_gic_ready', 'armcpu_timer_interrupts', 'armcpu_ipi_sent', 'armcpu_ipi_interrupts',
           'armcpu_ipi_selftest_sent', 'armcpu_core_timer', 'armcpu_core_sgi', 'armcpu_smp_requested', 'armcpu_smp_running',
           'armcpu_quiesce_calls', 'armcpu_halt_calls', 'armcpu_gic_stride', '_ZL8gSelfIpi', '_ZL7gSpiIpi',
           'BootArgs', 'const_boot_args', 'ptov_table', 'ml_outside_memory_pages', 'ml_outside_memory_refused',
           'ml_static_mfree_pages', 'ml_static_mfree_dropped_calls', 'ml_static_mfree_dropped_bytes')
# From this build's driver map, EFI ABI and Entry.S. Verify the entire loaded .text, not just these offsets.
RVAS = {'driver': 0x1050, 'request': 0x133c, 'parse': 0x1b78, 'parsed': 0x1b7c, 'refused': 0x1474,
        'handle': 0x20cc, 'locate': 0x2108, 'gop': 0x20d8, 'video': 0x20dc,
        'span': 0x5760, 'sample': 0x536c, 'sampled': 0x5370, 'take': 0x5a0c, 'taken': 0x5a10, 'allocated': 0x25d4,
        'final': 0x398c, 'mapped': 0x3990, 'inputs': 0x39c8, 'outside': 0x3ac8, 'describe': 0x3b04,
        'described': 0x3b08, 'exit': 0x3b38, 'exited': 0x3b3c, 'flush': 0x9a1c, 'flushed': 0x9a50,
        'enter': 0x9958, 'branch': 0x9a18}
# Two paths in the same pmap_startup loop: first page and subsequent pages.
PAGE_SITES = {'test1': 0x220, 'tested1': 0x224, 'mark1': 0x230, 'marked1': 0x234, 'queue1': 0x278, 'queued1': 0x27c,
              'test': 0x468, 'tested': 0x46c, 'mark': 0x41c, 'marked': 0x420, 'queue': 0x498, 'queued': 0x49c, 'counted': 0x298}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def loaded(path):
    """Model DarwinBoot ZeroMem + copying LC_SEGMENT_64 regions; file holes need not be zero."""
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as file:
        info = os.fstat(file.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1 and info.st_size == KERNEL and
                path.resolve(strict=True) == path and os.path.samestat(info, path.lstat()), 'not the fixed C2 fileset path')
        header = file.read(0x8000)
        segments = []
        for cmd, pos, size in collection.commands(header, 0, 12):
            if cmd == 0x19:
                require(size >= 72, 'short outer segment')
                base, length, start, count = struct.unpack_from('<4Q', header, pos+24)
                require(base == VA+start and length == count > 0 and start+count <= KERNEL, 'outer segment coordinates')
                segments.append((start, start+count))
        original, state = hashlib.sha256(), hashlib.sha256()
        index = 0
        file.seek(0)
        for start, end in sorted(segments):
            require(index <= start, 'loaded segment overlap')
            for left, right, copy in ((index, start, False), (start, end, True)):
                while left < right:
                    n = min(MIB, right-left)
                    block = file.read(n)
                    require(len(block) == n, 'short C2 input')
                    original.update(block)
                    state.update(block if copy else bytes(n))
                    left += n
            index = end
        after = os.fstat(file.fileno())
        require(original.hexdigest() == FILESET and len(segments) == 10 and index == KERNEL and not file.read(1) and
                (after.st_mtime_ns, after.st_ctime_ns, after.st_size) == (info.st_mtime_ns, info.st_ctime_ns, KERNEL) and
                os.path.samestat(info, path.lstat()) and
                state.hexdigest() == '23a32c8669980182f4cad8de1026aba7134e96e6434f180bf43f01ca088ca686', 'C2 memory image')
        return state.hexdigest(), sum(end-start for start, end in segments)


def addresses(out):
    files = out/'c2-fileset'
    native = out/'c2/mach.development.bcm2837'
    require(sha(files/'kernel.json') == 'ae83c9bbf91bfd8a8aa4d0b96f921ae0f936366f3f68445ae7d02ad98bacd48c' and
            sha(files/'verified.json') == 'cc8129d7560eafc3c2e824ff89133f7d8bff8cf693c7564ff4c0d5641048d9ee', 'C2 layout')
    report = json.loads((files/'verified.json').read_text())
    require(report['profile'] == 'c2' and lease.digest(native) == report['native_sha256'] and int(report['base'], 16) == VA,
            'native C2 or base drift')
    layout = json.loads((files/'kernel.json').read_text())['statistics']['segment_layout']
    names = set(GLOBALS)
    data = {}
    for line in c2.run('xcrun', 'nm', '-n', native).splitlines():
        row = line.split()
        if len(row) != 3 or row[2][1:] not in names:
            continue
        name, addr = row[2][1:], int(row[0], 16)
        for seg in ('__DATA', '__DATA_CONST'):
            r = layout[seg]
            delta = addr-int(r['old'], 16)
            if 0 <= delta < int(r['size'], 16):
                require(name not in data and row[2] == '_'+name, 'ambiguous data symbol')
                data[name] = PA+int(r['new'], 16)-VA+delta
    require(set(data) == names and all(PA < p < BOOT-32 for p in data.values()), 'missing or out-of-range globals')
    pcs = c2.addresses(native, report['text_delta'], (*EXTRA, *guard.Monitor.points(False)))
    pcs['init_set_result'] = pcs[guard.UNPACK]+guard.RETURNS['init_set_result'][1]
    require(pcs.pop('__start') == VA+ENTRY-PA and all(0xfffffff00b924000 <= p < 0xfffffff00c320000 for p in pcs.values()),
            'unexpected text segment')
    pcs.update({k: pcs['_pmap_startup']+offset for k, offset in PAGE_SITES.items()})
    pcs['defer'] = pcs.pop('_ml_static_mfree.cold.2')
    pcs.update(created=pcs['defer']+0x18, stored=pcs['defer']+0x38, released=pcs['_machine_lockdown']+0x30,
               available=pcs['_initialize_ram_ranges']+0x90)
    pcs.update(physical=ENTRY, map_service=lease_trace.FIRMWARE['map'], page_service=lease_trace.FIRMWARE['take'],
               exit_service=0x476915e0)
    return pcs, data


def points(pcs, case):
    graphics = CASES[case][0]
    result = {**pcs, **{k: LOADER[graphics]+off for k, off in RVAS.items()},
              'dispatch': APP[graphics]+0x30ec, 'returned': APP[graphics]+0x30f0,
              'notice': APP[graphics]+0x242c, 'menu_ready': APP[graphics]+0x9f64}
    require(len(set(result.values())) == len(result) and all(re.fullmatch('[a-zA-Z_][a-zA-Z_0-9]*', k) for k in result),
            'duplicate or invalid span points')
    return result


def property_offset(tree, key, size):
    field = struct.pack('<32sI', key.encode('ascii'), size)
    require(len(key) <= 32 and tree.count(field) == 1, 'missing or ambiguous property: '+key)
    pos = tree.index(field)+36
    require(not pos % 4 and pos+size <= len(tree), 'ADT field bounds')
    return pos


def dirty_slot(blob):
    # Fixed refusal: only the final byte of the required empty excluded table differs.
    pos = property_offset(blob, 'darwinboot-memory-excluded', 1024)
    require(blob[pos:pos+1024] == bytes(1024), 'nonempty control input')
    return blob[:pos+1023]+b'\x01'+blob[pos+1024:]


def expected_files(case):
    require(case in CASES, 'unknown C2 span case')
    return {'BOOT/BOOTAA64.EFI': EFI['UniXNU'], 'UniXNU/Payloads/DarwinBoot.efi': EFI['DarwinBoot'],
            'UniXNU/Payloads/kernel.macho': FILESET, 'UniXNU/Payloads/kernel.macho.trustcache': CACHE,
            'UniXNU/unixnu.toml': digest(c2.CONFIG.format(args=ARGS).encode()), ADT: INPUTS[case]}


def stage(tmp, out, case):
    lease.private(tmp)
    graphics, slots = CASES[case]
    require(not any(tmp.iterdir()) and len(ARGS) == 253, 'empty private C2 work directory')
    report = c2.stage(tmp, out, True)
    expected = json.loads((ROOT/'evidence/xnu.json').read_text())['filesets']['c2']
    require(report['efi'] == EFI and report['profile'] == 'c2' and report['sha256'] == expected['sha256'] == FILESET and
            report['trust_sha256'] == CACHE and
            report['bytes'] == KERNEL and report['adt_keys'] == ['TrustCache'] and report['args'] == c2.ARGS,
            'wrong base fileset or staging')
    folder = tmp/'synthetic/EFI/UniXNU'
    dt = folder/'Payloads/kernel.macho.adt'
    original = adt.decode(dt.read_bytes())
    config = {'payload': {'adt': {'chip_id': '6050', 'owned_memory_size': SIZE, 'owned_memory_excluded_ranges': slots,
                                  'owned_memory_outside_ranges': 64, 'loader_inputs': True}},
              'adt': toml(collection.PROFILE)['adt']}
    chosen = config['adt']['chosen']
    chosen.setdefault('u32', {})['kernel-ctrr-to-be-enabled'] = 0
    for key in ('boot-uuid', 'apfs-preboot-uuid'):
        chosen['string'].pop(key)
        del original['/chosen'][key]
    blob = sys.modules['unixnu.phandle_candidate'].generate(tmp/'virt.dtb', config, unique_chip_id='1', trust=True)
    clean = adt.normalized_adt(blob)
    original['/chosen'].update({'random-seed': bytes(256), 'darwinboot-memory-size': struct.pack('<Q', SIZE),
                               'darwinboot-memory-excluded': bytes(slots*16), 'darwinboot-loader-inputs': bytes(64),
                               'darwinboot-memory-outside': bytes(1024)})
    require(adt.decode(clean) == original and len(blob) == 14072+slots*16 and
            not {'root-matching', 'darwinboot-memory-outside-kept'} & original['/chosen'].keys() and
            original['/chosen']['dram-base'] == struct.pack('<Q', BANK) and
            original['/chosen']['dram-size'] == struct.pack('<Q', END-BANK), 'unexpected C2 ADT delta')
    guard.volatile_proxy(original['/chosen'])
    if case == 'dirty-slot':
        blob, clean = dirty_slot(blob), dirty_slot(clean)
    dt.write_bytes(blob)
    (folder/'unixnu.toml').write_text(c2.CONFIG.format(args=ARGS))
    files = expected_files(case)
    require(digest(clean) == files[ADT], 'unexpected ADT bytes')
    for f in (tmp/'synthetic').rglob('*'):
        require(not f.is_symlink(), 'indirect ESP file')
        if f.is_file():
            f.chmod(0o400)
    staged = check_tree(tmp, files)
    require(staged == blob and graphics == (case != 'headless'), 'wrong ADT staging')
    return clean, files


def check_tree(tmp, files):
    lease.private(tmp)
    require(any(files == expected_files(c) for c in CASES) and (tmp/'synthetic').resolve(strict=True) == tmp/'synthetic',
            'unapproved ESP contract')
    boot = tmp/'synthetic/EFI'
    expected = {boot/name for name in files} | {boot, boot/'BOOT', boot/'UniXNU', boot/'UniXNU/Payloads'}
    require(set((tmp/'synthetic').rglob('*')) == expected and all(not p.is_symlink() for p in expected), 'ESP contents')
    blob = lease.checked(boot/'UniXNU/Payloads/kernel.macho.adt', 16384)
    for name, value in files.items():
        path = boot/name
        info = path.lstat()
        require(path.is_file() and info.st_mode & 0o7777 == 0o400 and info.st_nlink == 1 and info.st_uid == os.getuid() and
                (digest(adt.normalized_adt(blob)) if name.endswith('.adt') else lease.digest(path)) == value, 'ESP input changed')
    return blob


def header(case, pcs, data, clean):
    seed = property_offset(clean, 'random-seed', 256)
    require(clean[seed:seed+256] == bytes(256), 'seed placeholder')
    watch = points(pcs, case)
    lines = [f'#define APP {APP[CASES[case][0]]:#x}ULL', f'#define DRIVER {LOADER[CASES[case][0]]:#x}ULL',
             f'#define GRAPHICS {int(CASES[case][0])}',
             f'#define TREE_SIZE {len(clean)}', f'#define SEED {seed}']
    lines.extend(f'#define D_{k} {v:#x}ULL' for k, v in sorted(data.items()))
    lines.extend(f'#define P_{k} {v:#x}ULL' for k, v in sorted(watch.items()))
    lines.extend(f'#define SET_{i} P_{name}' for i, name in enumerate(guard.SET_CHAIN))
    lines.append('static const struct point points[] = {')
    lines.extend(f'    {{P_{k}, "{k}"}},' for k in sorted(watch, key=watch.get))
    return ('\n'.join(lines)+'\n};\n').encode()


def toolchain():
    qemu, _ = lease.firmware()
    include = qemu.parents[1]/'include'
    library = GLIB/'lib/libglib-2.0.0.dylib'
    require(lease.digest(qemu) == QEMU and (ROOT/'build/nix-tools/glib-dev-dev').resolve(strict=True) == DEV and
            str(library) in probe.run('/usr/bin/otool', '-L', qemu) and
            sha(include/'qemu-plugin.h') == '335d4e472067e914add598b60d1f7cf0dc029cd48f62f66656d6a88c54d8d9f9',
            'pinned QEMU 11.1.2 and GLib 2.90.1 required')
    return include, library


def compile_observer(tmp, definitions):
    include, library = toolchain()
    lease.store(tmp/'span_points.h', definitions)
    bundle = tmp/'span.bundle'
    subprocess.run([lease.CC, '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-fvisibility=hidden', '-isystem', include,
                    '-isystem', DEV/'include/glib-2.0', '-isystem', GLIB/'lib/glib-2.0/include', '-iquote', tmp,
                    '-bundle', '-Wl,-undefined,dynamic_lookup', PLUGIN, library, '-o', bundle],
                   cwd=tmp, stdin=subprocess.DEVNULL, check=True, timeout=40)
    external = [r.split() for r in probe.run('/usr/bin/nm', '-g', bundle).splitlines()]
    require([r[-1] for r in external if r[0] != 'U'] == ['_qemu_plugin_install', '_qemu_plugin_version'] and
            {r[-1] for r in external if r[0] == 'U' and r[-1].startswith('_qemu_plugin_')} == {'_qemu_plugin_'+s for s in
             ('get_registers', 'outs', 'read_memory_hwaddr', 'read_register', 'register_vcpu_init_cb',
              'register_vcpu_insn_exec_cb', 'register_vcpu_tb_trans_cb', 'tb_get_insn', 'tb_n_insns', 'insn_vaddr',
              'translate_vaddr')}, 'unexpected QEMU plugin ABI')
    return lease.digest(bundle)


def text_digest(name, expected):
    image = (c2.MODULES/(name+'.efi')).read_bytes()
    start = struct.unpack_from('<I', image, 60)[0]
    section = start+24+struct.unpack_from('<H', image, start+20)[0]
    title, length, va, _, offset = struct.unpack_from('<8s4I', image, section)
    require(digest(image) == EFI[name] and (title.rstrip(b'\0'), length, va) == (b'.text', expected, 4096) and
            offset+length <= len(image), 'EFI text: '+name)
    return digest(image[offset:offset+length])


def inputs(out):
    require(os.geteuid() != 0 and out.resolve(strict=True) == out and re.fullmatch(r'/private/tmp/denali-[a-z0-9_]{8}/out', str(out))
            and shutil.disk_usage(ROOT).free > 11 << 30, 'local C2 workspace, non-root, free space')
    lease.private(out.parent)
    require(out.stat().st_uid == os.getuid() and not out.stat().st_mode & 0o022 and check('core') == CORE,
            'workspace ownership or fixed UniXNU checkout')
    db = check('DarwinBoot')/'DarwinBootPkg/Driver'
    files = out/'c2-fileset'
    xnu = out/'tree/.cache/xnu-work/osfmk'
    src = {name: sha(db/name) for name in ('DarwinBoot.c', 'Entry.S', 'BootArgs.h', 'BootVideo.h', 'MemoryWindow.h', 'LoaderInputs.h')}
    src.update({name: sha(xnu/name) for name in ('arm/arm_init.c', 'arm64/arm_vm_init.c', 'arm/pmap/pmap.c',
                                                   'vm/vm_resident.c', 'arm64/machine_routines.c')})
    src.update({'ArmCpu.cpp': sha(out/'tree/drivers/ArmCpu/ArmCpu.cpp'), 'ArmCpu.o': sha(out/'tree/build/armcpu/ArmCpu.o'),
                'virt.dts': sha(ROOT/'probe/virt.dts'), 'span.c': sha(PLUGIN)})
    lib = CORE/'package/UniXNUPkg/Library/UniXNULib'
    src.update({name: sha(lib/name) for name in ('Main.c', 'Menu.c', 'Boot.c')})
    src.update({name: sha(out/'tree/.cache/xnu-work/iokit/Kernel'/name) for name in guard.KERNEL_INPUTS})
    require(all(src[name] == val for name, val in guard.KERNEL_INPUTS.items()), 'CHRP source drift')
    src.update({name: sha(xnu.parent/name) for name in ('libkern/c++/OSKext.cpp', 'libkern/c++/OSRuntime.cpp', 'osfmk/mach/kmod.h')})
    loaded_sha, copied = loaded(files/'kernel.macho')
    pcs, data = addresses(out)
    require(lease.digest(files/'kernel.macho.trustcache') == CACHE and
            (files/'kernel.macho.trustcache').stat().st_size == TRUST_SIZE, 'C2 trust cache')
    build = {'sources': src, 'profile': 'c2', 'driver_text_sha256': text_digest('DarwinBoot', 0x8a54),
                       'app_text_sha256': text_digest('UniXNU', 0x11184), 'efi': EFI,
                       'fileset': json.loads((files/'verified.json').read_text())['sha256'], 'loaded_sha256': loaded_sha,
                       'copied_bytes': copied, 'zero_filled_bytes': KERNEL-copied, 'qemu_sha256': QEMU, 'firmware': lease.FIRMWARE,
                       'api': 7, 'glib': '2.90.1', 'qemu': '11.1.2', 'trust_cache': CACHE,
                       'points': len(points(pcs, 'ramfb')), 'globals': len(data), 'args': ARGS}
    return pcs, data, build
