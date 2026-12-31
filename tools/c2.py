"""TCG-only C2 XNU probes. Use an ephemeral read-only FAT and private firmware vars."""
import argparse
import importlib.util
import json
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import collection
import efi
from adt import decode
from handoff import MODULES
from linked import verify_kernel
from r0 import context, require, sha
from sources import ROOT, check

from probe import run, tcg_args

# The TCG interrupt-masked latency includes translation time. Do not ship this scale on physical hardware.
ARGS = ('-v -noprogress serial=0 vc-text=1 timebase-hz=19200000 debug=0x14e cpus=1 smp=0 '
        'armcpu-spi-ipi=0 armcpu-self-ipi=0 window-auto=0 use_contiguous_hint=0 ml-timeout-global-scale=100')
CONFIG = '''version = 1
[boot]
timeout = 1
default = "c2"
[kits]
autoload = false
[[driver]]
path = "Payloads/DarwinBoot.efi"
[[entry]]
id = "c2"
title = "TCG C2 XNU (no userspace)"
type = "xnu"
path = "Payloads/kernel.macho"
args = "{args}"
'''
STAGES = ('__start', '_arm_init', '_arm_static_if_init', '_PE_init_platform', '_arm_vm_init', '_pmap_bootstrap',
          '_machine_startup', '_kernel_bootstrap', '_source_corecrypto14_bootstrap', '_OSRuntimeInitializeCPP',
          '_iokit_post_constructor_init', '_bsd_init', '_panic', '_panic_with_options', '_panic_trap_to_debugger',
          '_PE_init_iokit', '_InitIOKit', '_StartIOKitMatching', '_kernel_bootstrap_thread', '_corecrypto_kext_start',
          '_fipspost_post', '_bsd_bufferinit', '_IOKitBSDInit', '_IOFindBSDRoot', '_vfs_mountroot',
          '__ZN6ArmCpu5startEP9IOService', '_source_corecrypto14_start_once', '_amfi_interface_register',
          '_trust_cache_runtime_init', '_load_static_trust_cache', '_OSKextRemoveKextBootstrap', '_machine_lockdown',
          '_PE_lockdown_iokit', '_img4_interface_register', '_image4_v2_interface_register',
          '_ml_unsafe_kernel_text_init', '_ml_unsafe_kernel_text', '_bsd_autoconf', '_bsd_exec_setup',
          '_IOServiceWaitForMatchingResource', '_IOBSDNameMatching', '_mdevadd', '_mdevlookup', '_mdevstrategy',
          '_IOSecureBSDRoot', '_VFS_ROOT', '_set_rootvnode', '_devfs_kernel_mount', '_bsdinit_task',
          '_load_init_program', '_load_init_program_at_path')
MD_SIZE = 16 << 20


def fixture(tmp, mode):
    """Create only a disposable RAM image from the local test tree. Never take a device argument."""
    if mode == 'blank':
        return bytes(MD_SIZE)
    require(mode == 'hfs', 'unknown memory disk fixture')
    (tmp / 'root/dev').mkdir(parents=True)
    (tmp / 'root/mnt').mkdir(parents=True)
    (tmp / 'root/private/preboot').mkdir(parents=True)
    (tmp / 'root/.probe').write_bytes(b'diskless C2 fixture only\n')
    subprocess.run(['/usr/bin/hdiutil', 'create', '-fs', 'HFS+', '-volname', 'C2Scratch', '-srcfolder', 'root',
                    '-size', '16m', '-layout', 'NONE', '-format', 'UDTO', 'fixture.cdr'], cwd=tmp, check=True, timeout=45)
    data = (tmp / 'fixture.cdr').read_bytes()
    require(len(data) == MD_SIZE and data[1024:1028] == data[-1024:-1020] == b'H+\0\x04' and
            struct.unpack_from('>II', data, 1064) == (4096, 4096), 'scratch HFS+ geometry')
    return data


def stage(tmp, out, fileset, md=None, *, virt_ro=False, root_bundle=None, store_case=None, gop_phase=None,
          apfs_case=None, commit=None, app_case=None, pair_case=None, recovery_guard=False, hid_case=None, system_case=None,
          triad_case=None, composite_window=False, composite_publish=False, virt_smp=False, virt_xcall=None,
          virt_init=False):
    require(virt_xcall is None or (virt_smp and virt_xcall in (1, 2)), 'xcall requires the C2 two-vCPU fixture')
    require(not composite_window or virt_ro is True, 'window is isolated to the read-only fixture')
    require(not composite_publish or composite_window, 'publisher requires the composite window')
    triad = triad_case is not None
    if triad:
        import triad_fixture
        require(triad_case in triad_fixture.CASES and fileset is True and md is None and virt_ro is False and
                recovery_guard is False, 'dedicated guarded triad only')
    system = system_case is not None
    if system:
        import system_fixture
        require(system_case in system_fixture.CASES, 'unexpected secondary SystemOS case')
    hid = hid_case is not None
    if hid:
        from hid_fixture import CASES as hid_cases
        require(hid_case in hid_cases, 'unknown synthetic HID case')
    pair = pair_case is not None
    require(type(recovery_guard) is bool and (not recovery_guard or pair), 'recovery guard requires the signed TCG pair')
    if pair:
        from pair_fixture import CASES as pair_cases
        from pair_fixture import stage_pair
        require(pair_case in pair_cases, 'unexpected root pair case')
    app = app_case is not None
    require(not app or app_case in ('cached', 'bad-table', 'wired'), 'unexpected App profile')
    block = root_bundle is not None
    store = store_case is not None
    display = gop_phase is not None
    persistent = commit is not None
    if persistent:
        require(apfs_case is None and type(commit) is tuple and len(commit) == 2 and
                commit[0] in ('create', 'bad-claim', 'reopen') and type(commit[1]) is bytes and len(commit[1]) == 32,
                'unexpected APFS persistence case')
        apfs_case = 'match'
    apfs = apfs_case is not None
    probes = sum([virt_ro, block, store, display, apfs, app, pair, hid, system, triad])
    require(not probes or (fileset and (not md or composite_window) and probes == 1), 'separate NVMe probe')
    require(type(virt_init) is bool and (not virt_init or (fileset is True and md is None and
            apfs and not persistent and virt_xcall is None and probes == 1)), 'volatile APFS PID 1 fixture only')
    require(not virt_smp or (fileset is True and md is None and (not probes or virt_init)),
            'isolated C2 SMP fixture only')
    require(not display or type(gop_phase) is int and gop_phase in (1, 3, 4), 'unexpected TCG GOP phase')
    require(not apfs or apfs_case in ('match', 'foreign'), 'unexpected APFS case')
    if fileset:
        profile = ('virt-composite-window' if composite_window else 'virt-data' if store else
                   'virt-ro' if virt_ro else 'virt-root' if block else 'c2')
        if display:
            profile = 'virt-gop'
        if hid:
            profile = 'virt-hid'
        if pair:
            profile = 'virt-guard' if recovery_guard else 'virt-pair'
        if app:
            profile = 'virt-app'
        if triad:
            triad_fixture.private(tmp)
            profile = triad_fixture.PROFILE
        if system:
            profile = system_fixture.PROFILE
        if apfs:
            profile = 'virt-commit' if persistent else 'virt-apfs'
        kernel = out / (profile + '-fileset') / 'kernel.macho'
        report = collection.verify(out, profile, kernel.parent, collection.inputs(False)[0])
    else:
        kernel = out / 'standalone/mach.development.bcm2837'
        report = verify_kernel(kernel, 'c2')
        require(report['format'] == 'threaded', 'expected static C2 kernel')
    require(report['sha256'] == json.loads(kernel.with_name('verified.json').read_text())['sha256'], 'kernel drift')
    ctx = context(tmp)
    spec = importlib.util.spec_from_file_location('unixnu.phandle_candidate',
                                                  check('phandle') / 'scripts/unixnu/devicetree.py')
    generator = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = generator
    spec.loader.exec_module(generator)
    dtb = tmp / 'virt.dtb'
    dts = ROOT / 'probe/virt.dts'
    if virt_smp:
        source = dts.read_text()
        dts = tmp / 'virt-smp.dts'
        # Extend the existing QEMU-only fixture; never import the Denali affinity or conduit.
        dts.write_text(source + '''
&{/cpus} {
    cpu@1 {
        device_type = "cpu";
        compatible = "arm,armv8";
        reg = <1>;
    };
};
/ {
    psci {
        compatible = "arm,psci-0.2";
        method = "hvc";
    };
};
''')
    subprocess.run(['dtc', '-I', 'dts', '-O', 'dtb', '-o', dtb, dts], timeout=10, check=True)
    config = {'payload': {'adt': {'chip_id': '6050', 'owned_memory_size': 0x20000000}}, 'adt': ctx.board['adt']}
    # QEMU virt has no Apple CTRR. XNU's ml_unsafe_kernel_text_init needs an explicit u32, not an absent key.
    config['adt'].setdefault('chosen', {}).setdefault('u32', {})['kernel-ctrr-to-be-enabled'] = 0
    if block or apfs or app or pair or hid or system or triad:
        # Only the explicit root experiments below may supply a UUID match. No implicit profile selection.
        config['adt']['chosen'].get('string', {}).pop('boot-uuid', None)
    if hid or system:
        config['adt']['chosen'].get('string', {}).pop('apfs-preboot-uuid', None)
    if pair or triad:
        selector, policies = triad_fixture.stage(tmp, out, triad_case) if triad else stage_pair(tmp, out, pair_case)
        config['adt']['chosen'].get('string', {}).pop('apfs-preboot-uuid', None)
        config['payload']['adt']['root_match_volume_uuid'] = selector
    if persistent:
        config['payload']['adt']['persistent_data'] = True
        config['adt']['chosen'].setdefault('bytes', {})['denali-store-sha256'] = commit[1].hex()
    if store:
        config['payload']['adt'].update(packed_data_ramdisk=True, persistent_data=True)
        config['adt']['chosen']['u32']['denali-virt-data'] = 1
    adt = generator.generate(dtb, config, unique_chip_id='1', trust=fileset, data=bool(md) or store or apfs or app or system,
                             root_policies=block or app or pair or system or triad)
    nodes = decode(adt)
    chosen = nodes['/chosen']
    mappings = nodes['/chosen/memory-map']
    expected = {'name'} | ({'TrustCache'} if fileset else set()) | ({'RAMDisk'} if md else set())
    if apfs or app or system:
        expected.add('RAMDisk')
        require('boot-uuid' not in chosen and 'root-matching' not in chosen and mappings['RAMDisk'] == bytes(16),
                'wrong scratch RAM image mapping')
    if persistent:
        require(chosen['denali-store-sha256'] == commit[1] and 'ephemeral-storage' not in chosen, 'wrong store claim')
    if store:
        expected.add('PackedRAMDisk')
        require('ephemeral-storage' not in chosen and mappings['PackedRAMDisk'] == bytes(16) and
                chosen['denali-virt-data'] == struct.pack('<I', 1), 'packed seed or wrong ADT')
    if pair or triad:
        expected.add('RootPolicies')
        xml = ('<dict><key>IOProviderClass</key><string>IOMedia</string><key>IOPropertyMatch</key>'
               f'<dict><key>UUID</key><string>{selector}</string></dict></dict>\0').encode('ascii')
        require('boot-uuid' not in chosen and 'apfs-preboot-uuid' not in chosen and chosen['root-matching'] == xml and
                mappings['RootPolicies'] == bytes(16),
                'expected only the selected APFS UUID match')
    if block or app or system:
        expected.add('RootPolicies')
        require('boot-uuid' not in chosen and 'root-matching' not in chosen and mappings['RootPolicies'] == bytes(16),
                'unexpected block boot selection')
    require(set(mappings) == expected and 'text-fixups' not in chosen and
            chosen['kernel-ctrr-to-be-enabled'] == bytes(4) and
            chosen['darwinboot-memory-size'] == struct.pack('<Q', 512 << 20) and
            [k for k in nodes if k.startswith('/cpus/')] ==
            (['/cpus/cpu0', '/cpus/cpu1'] if virt_smp else ['/cpus/cpu0']) and
            nodes['/arm-io/intc']['AAPL,phandle'] == nodes['/arm-io/intc']['interrupt-parent'], 'TCG ADT')
    if virt_smp:
        require([(nodes[f'/cpus/cpu{i}']['reg'], nodes[f'/cpus/cpu{i}']['state']) for i in range(2)] ==
                [(bytes(4), b'running\0'), (struct.pack('<I', 1), b'waiting\0')] and
                nodes['/psci']['method'] == b'hvc\0', 'wrong C2 SMP affinity, state, or conduit')
    boot = tmp / 'synthetic/EFI/BOOT'
    boot.mkdir(parents=True)
    payload = boot.parent / 'UniXNU/Payloads'
    payload.mkdir(parents=True)
    report['efi'] = {}
    for name, path, subsystem in [('UniXNU', boot / 'BOOTAA64.EFI', 10),
                                  ('DarwinBoot', payload / 'DarwinBoot.efi', 11)]:
        data = (MODULES / (name + '.efi')).read_bytes()
        efi.inspect(data, name, subsystem)
        path.write_bytes(data)
        report['efi'][name] = sha(path)
    report['args'] = ARGS + (' rd=md0' if md else '') + (' denali-tcg-ro=1' if virt_ro else '')
    if composite_publish:
        report['args'] += ' offline-apfs-load=1'
    if virt_smp:
        args = report['args'].split()
        for flag in ('cpus=1', 'smp=0', 'armcpu-self-ipi=0'):
            args.remove(flag)
        report['args'] = ' '.join(args + ['smp=1', 'armcpu-self-ipi=1', 'smp-gic=0'])
    if virt_xcall is not None:
        report['args'] += f' denali-c2-xcall={virt_xcall}'
    if pair or triad:
        (payload/'kernel.macho.vroot').write_bytes(policies)
        report['policies_sha256'] = sha(payload/'kernel.macho.vroot')
        if triad:
            with triad_fixture.disk(tmp, triad_case) as digest:
                report['disk_sha256'] = digest
        else:
            report['disk_sha256'] = sha(tmp/'mock.raw')
        report['args'] += ' native-source-storage=1 sp11-nvme-root=1 native-vroot-cache='+('8' if triad else '0')
    if system:
        require('apfs-preboot-uuid' not in chosen, 'extra SystemOS boot selector')
        scratch, policies, report['disk_sha256'] = system_fixture.stage(tmp, out, system_case)
        (payload/'scratch.bin').write_bytes(scratch)
        (payload/'kernel.macho.vroot').write_bytes(policies)
        report['md_sha256'] = sha(payload/'scratch.bin')
        report['policies_sha256'] = sha(payload/'kernel.macho.vroot')
        report['args'] += ' rd=md0 offline-apfs-load=1 tcgsys=1 native-vroot-cache=8'
    if app:
        from app import payloads
        scratch, policies = payloads(out, app_case)
        (payload/'scratch.bin').write_bytes(scratch)
        (payload/'kernel.macho.vroot').write_bytes(policies)
        report['envelope_sha256'] = sha(payload/'scratch.bin')
        report['policies_sha256'] = sha(payload/'kernel.macho.vroot')
        report['args'] += ' rd=md0 offline-apfs-load=1 tcgapp=1 native-vroot-cache='+('0' if app_case == 'wired' else '8')
    if apfs:
        report['args'] += ' rd=md0 offline-apfs-load=1 tcgapfs=' + ('1' if apfs_case == 'match' else '2')
    if persistent:
        report['args'] += ' data-fua=1' + (' tcgcommit=1 data-reset=1' if commit[0] == 'create' else ' tcgcommit=2')
        report['store_claim'] = commit[1].hex()
    if hid:
        require(not {'boot-uuid', 'root-matching', 'apfs-preboot-uuid'}.intersection(chosen) and
                expected == {'name', 'TrustCache'}, 'unexpected HID storage selection')
        report['args'] += ' sam-legacy-mouse=1 tcghid='+('2' if hid_case == 'bad-crc' else '1')
        if hid_case != 'disabled':
            report['args'] += ' sp11-sam-hid=1'
    if display:
        report['args'] += (' offline-mobile-graphics-load=1 offline-legacy-register=1 offline-legacy-gop=1'
                           f' offline-legacy-phase={gop_phase} tcggop=1')
    if block:
        report['args'] += ' denali-tcg-root=1 rd=disk0'
        (payload / 'kernel.macho.vroot').write_bytes(root_bundle)
    if store:
        from persist import packed
        mode = {'create': 1, 'reopen': 2, 'foreign': 2, 'bad-backup': 2, 'sync-error': 3, 'recover': 2}[store_case]
        report['args'] += f' denali-tcg-data={mode}' + (' data-reset=1' if mode == 1 else '')
        seed = packed()
        if store_case == 'foreign':
            seed = seed[:-1] + bytes([seed[-1] ^ 1])
        (payload / 'seed.bin').write_bytes(seed)
        report['seed_sha256'] = sha(payload / 'seed.bin')
    menu = CONFIG.format(args=report['args'])
    if store:
        menu += 'initrd = "Payloads/seed.bin"\n'
    if app or system:
        menu += 'initrd = "Payloads/scratch.bin"\n'
    if apfs:
        from apfs import envelope
        scratch = payload / 'scratch.bin'
        scratch.write_bytes(envelope(out / 'virt-apfs'))
        report['envelope_sha256'] = sha(scratch)
        menu += 'initrd = "Payloads/scratch.bin"\n'
    if md:
        require(fileset and mappings['RAMDisk'] == bytes(16), 'md0 mapping')
        scratch = payload / 'scratch.bin'
        scratch.write_bytes(fixture(tmp, md))
        report['md_sha256'] = sha(scratch)
        menu += 'initrd = "Payloads/scratch.bin"\n'
    (payload.parent / 'unixnu.toml').write_text(menu)
    (payload / 'kernel.macho.adt').write_bytes(adt)
    report['adt_keys'] = sorted(expected - {'name'})
    shutil.copyfile(kernel, payload / 'kernel.macho')
    require(sha(payload / 'kernel.macho') == report['sha256'], 'staged XNU bytes')
    if fileset:
        trust = payload / 'kernel.macho.trustcache'
        shutil.copyfile(kernel.with_name(trust.name), trust)
        require(sha(trust) == report['trust_sha256'] and mappings['TrustCache'] == bytes(16), 'staged trust bundle')
    return report


def addresses(kernel, delta, extra=()):
    stages = set(STAGES).union(extra)
    symbols = {}
    for line in run('xcrun', 'nm', '-n', kernel).splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[2] in stages:
            symbols[parts[2]] = int(parts[0], 16) + delta
    require(set(symbols) == stages, f'missing XNU checkpoints: {stages - symbols.keys()}')
    return symbols


class DataMedium:
    """Only this disposable, exclusively created file may be reopened across Data TCG runs."""
    def __init__(self, initial):
        require(type(initial) is bytes and len(initial) == 64 << 20, 'synthetic medium size')
        self.directory = tempfile.TemporaryDirectory()
        self.path = Path(self.directory.name).resolve() / 'data.raw'
        self.stream = self.path.open('x+b')
        self.stream.write(initial)
        self.stream.flush()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.stream.close()
        self.directory.cleanup()

    def checked_path(self):
        stat = os.fstat(self.stream.fileno())
        require(os.path.samestat(self.path.lstat(), stat) and self.path.is_file() and stat.st_nlink == 1 and
                stat.st_size == 64 << 20 and ',' not in str(self.path), 'Data scratch file changed')
        return self.path

    def snapshot(self):
        return self.checked_path().read_bytes()


def trace(tmp, symbols, graphics, prefix, cpu_model, *, nvme=False, data_medium=None, screenshot=False,
          composite=None):
    require((composite is not None) == prefix.startswith('nvme-composite-'), 'composite trace tag')
    if composite is not None:
        probe_symbols = set(symbols)-set(STAGES)
        require(composite in ('valid', 'foreign') and prefix.endswith('-'+composite) and set(STAGES) <= set(symbols) and
                probe_symbols in ({'_denali_ro_start', '_denali_ro_scan', '_denali_ro_result'},
                                  {'_denali_ro_start', '_denali_composite_open', '_denali_ro_result'},
                                  {'_denali_ro_start', '_denali_composite_open', '_denali_composite_publish',
                                   '_denali_composite_media', '_denali_ro_result'},
                                  {'_denali_ro_start', '_denali_composite_open', '_denali_composite_publish',
                                   '_denali_composite_media', '_denali_ro_result', '_denali_composite_mount'}) and nvme and not graphics and
                data_medium is None and not screenshot and cpu_model == 'cortex-a710', 'isolated composite trace only')
        image = tmp/'mock.raw'
        ino = image.lstat()
        require(image.resolve(strict=True) == image and stat.S_ISREG(ino.st_mode) and ino.st_nlink == 1 and
                ino.st_mode & 0o777 == 0o400 and ino.st_size == 2000409264*512, 'frozen composite disk only')
    commit = '_denali_commit_begin' in symbols
    app = '_denali_app_start' in symbols
    pair = '_denali_pair_event' in symbols
    hid = '_denali_hid_event' in symbols
    system = '_denali_system_event' in symbols
    triad = '_denali_triad_event' in symbols
    require(triad == prefix.startswith('triad-') == any(n.startswith('_denali_triad_') for n in symbols), 'triad trace tag')
    if triad:
        import triad_capture
        import triad_fixture
        cases = {'triad-'+single+case: case for single in ('', 'single-') for case in triad_fixture.CASES}
        require(prefix in cases and nvme is True and data_medium is None and graphics is False and cpu_model == 'cortex-a710'
                and not (system or app or pair or hid or commit or screenshot) and set(symbols) == triad_capture.REQUIRED,
                'isolated, fully monitored triad only')
        triad_fixture.private(tmp)
    require(system == prefix.startswith('system-'), 'SystemOS trace tag')
    if system:
        import system_fixture
        cases = {'system-'+single+case: case for single in ('', 'single-') for case in system_fixture.CASES}
        require(prefix in cases and nvme and data_medium is None and graphics and cpu_model == 'cortex-a710' and
                not (app or pair or hid or commit or screenshot) and not any(n in symbols for n in
                ('_denali_apfs_start', '_denali_root_start', '_denali_data_start', '_denali_ro_start', '_denali_gop_event')) and
                not (tmp/'mock.raw').exists(), 'isolated secondary SystemOS only')
    require(hid == prefix.startswith('hid-'), 'HID trace tag')
    if hid:
        require(not (nvme or graphics or screenshot or app or pair or commit) and data_medium is None and
                cpu_model == 'cortex-a710' and not any(n in symbols for n in ('_denali_apfs_start', '_denali_root_start',
                '_denali_data_start', '_denali_gop_event', '_denali_ro_start')), 'diskless synthetic HID only')
    monitored = '_PEWriteNVRAMProperty' in symbols
    if not triad and (monitored or '_denali_recovery_stop' in symbols):
        kind = 'guard' if '_denali_recovery_stop' in symbols else 'control'
        require(pair and monitored and prefix.startswith('pair-'+kind+'-'), 'recovery monitor requires the isolated pair')
    if pair:
        require(nvme and data_medium is None and not screenshot and prefix.startswith('pair-') and not app and not commit
                and not any(n in symbols for n in ('_denali_apfs_start', '_denali_root_start', '_denali_data_start',
                            '_denali_gop_event', '_denali_ro_start')), 'isolated read-only pair required')
        disk = (tmp/'mock.raw').lstat()
        require(disk.st_nlink == 1 and disk.st_size == 128 << 20 and disk.st_mode & 0o777 == 0o400, 'pair scratch file')
    if app:
        require(not nvme and data_medium is None and not screenshot and prefix.startswith('app-') and not commit
                and not any(n in symbols for n in ('_denali_apfs_start', '_denali_root_start', '_denali_data_start',
                            '_denali_gop_event', '_denali_ro_start')), 'App test accepts no storage transports or displays')
    if commit:
        require('_denali_apfs_start' in symbols and '_denali_data_start' not in symbols and not nvme and not screenshot
                and type(data_medium) is DataMedium and prefix.startswith('commit-'), 'isolated APFS store required')
    elif '_denali_apfs_start' in symbols:
        require(not nvme and data_medium is None and not screenshot and prefix.startswith('apfs-'),
                'APFS scratch profile must be diskless')
    cmd = tcg_args(tmp, graphics, 1024)
    if data_medium is not None:
        require(commit or (not nvme and '_denali_data_start' in symbols and type(data_medium) is DataMedium and
                prefix.startswith('data-')), 'isolated Data profile required')
        serial = 'C2ApfsOnly' if commit else 'C2DataOnly'
        cmd.extend(['-drive', f'if=none,id=scratch,format=raw,file={data_medium.checked_path()},cache=writethrough',
                    '-device', f'nvme,addr=0x3,serial={serial},drive=scratch'])
    elif system or triad:
        serial = triad_fixture.SERIAL if triad else 'C2SystemOnly'
        cmd.extend(['-drive', 'if=none,id=scratch,format=vmdk,readonly=on,file=mock.vmdk',
                    '-device', f'nvme,addr=0x3,serial={serial},drive=scratch'])
        for event in ('mmio_start_success', 'mmio_stopped', 'mmio_shutdown_set', 'mmio_shutdown_cleared'):
            cmd.extend(['-trace', 'enable=pci_nvme_'+event])
    elif nvme:
        require((tmp / 'mock.raw').is_file() and not (tmp / 'mock.raw').is_symlink(), 'no mock disk')
        serial = ('C2Composite' if composite == 'valid' else 'C2Foreign') if composite else (
            'C2PairOnly' if pair else 'C2Synthetic')
        cmd.extend(['-drive', 'if=none,id=scratch,format=raw,readonly=on,file=mock.raw',
                    '-device', f'nvme,addr=0x3,serial={serial},drive=scratch'])
        if composite:
            fat = 'virtio-blk-pci,drive=esp'
            cmd[cmd.index(fat)] = fat+',bootindex=1'
            cmd.extend(['-boot', 'strict=on'])
    if nvme or data_medium is not None:
        cmd[cmd.index('-machine') + 1] += ',highmem=off'
        for event in ('io_cmd', 'admin_cmd', 'read', 'write', 'flush_ns'):
            cmd.extend(['-trace', 'enable=pci_nvme_' + event])
    if monitored:
        # The firmware itself issues flash commands. Keep this positive control before the physical XNU PC.
        for event in ('pflash_io_write', 'pflash_data_write', 'pflash_data_write_block', 'pflash_write_block_erase',
                      'pflash_sector_erase_start', 'pflash_chip_erase_start', 'virtio_blk_handle_write',
                      'qemu_system_shutdown_request', 'qemu_system_powerdown_request', 'arm_psci_call'):
            cmd.extend(['-trace', 'enable='+event])
    cmd[cmd.index('-cpu') + 1] = cpu_model + ',cntfrq=19200000'
    # First entry is physical: loader aligns the base modulo 2 MiB. Cover every possible
    # 512 MiB contiguous span in virt RAM, then check the exact address against the serial log.
    entry = symbols['__start']
    candidates = [pa + (entry - 0xfffffff007000000) for pa in range(0x40000000, 0x60000000, 0x200000)]
    if app or pair or hid or system or triad:
        # These fixtures require a fixed firmware placement. With nochain, testing 256 possible
        # placements on every TB slows EDK2 dramatically. A different actual handoff must fail verification.
        candidates = [0x48004000 + entry - 0xfffffff007004000]
    filters = ','.join(f'{pc:#x}+4' for pc in [*candidates, *symbols.values()])
    # The CPU log alone records these entry registers; exec also logs every TB chaining operation
    # outside the address filter, which can stall a probe under other compilation workloads.
    # Multiple signed headers can be opened on the same edge. Require every call's arguments.
    cmd.extend(['-d', 'cpu,nochain' if app or pair or hid or system or triad else 'cpu', '-dfilter', filters, '-D', 'cpu.log'])
    # EDK2 also probes the NVMe namespaces before starting UniXNU; allow that in the wall-clock budget.
    timeout = 65 if nvme or data_medium is not None or '_denali_gop_event' in symbols or '_denali_apfs_start' in symbols else 35
    if app or pair:
        timeout = 120
    if monitored and prefix.endswith(('-foreign', '-bad-media')):
        # Only the extra flash/return-PC monitor must observe the full 60 guest seconds after root search.
        timeout = 180
    if triad:
        with triad_fixture.disk(tmp, cases[prefix]):
            raw, complete = triad_capture.capture(cmd, tmp, symbols)
    elif system:
        # Keep an open, verified descriptor and all three immutable inodes throughout execution.
        with system_fixture.disk(tmp, cases[prefix]):
            try:
                result = subprocess.run(cmd, cwd=tmp, timeout=150, check=False, stdout=subprocess.PIPE,
                                        stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
                raw = result.stdout
                complete = result.returncode == 0
            except subprocess.TimeoutExpired as exc:
                raw = exc.stdout or b''
                complete = True  # termination only; require explicit test endpoint and quiescence in the uncut trace
    elif hid:
        # A wall-clock cutoff can miss BSD on a busy host or reach recovery after a quick HID test.
        from hid_capture import capture
        raw, complete = capture(cmd, tmp, symbols, prefix)
    elif screenshot:
        require(graphics and not nvme and data_medium is None and '_denali_gop_event' in symbols and
                prefix.startswith('gop-') and not (tmp/'frame.ppm').exists(), 'isolated ramfb capture')
        cmd[cmd.index('-serial')+1] = 'file:serial.log'
        cmd[cmd.index('-monitor')+1] = 'stdio'
        with (tmp/'monitor.log').open('wb') as monitor, subprocess.Popen(
                cmd, cwd=tmp, stdin=subprocess.PIPE, stdout=monitor, stderr=subprocess.STDOUT) as proc:
            try:
                proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                try:
                    proc.communicate(b'stop\nscreendump frame.ppm\nquit\n', timeout=15)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    raise
        require(proc.returncode == 0 and (tmp/'frame.ppm').is_file(), 'ramfb capture failed')
        raw = (tmp/'serial.log').read_bytes()
    else:
        try:
            result = subprocess.run(cmd, cwd=tmp, timeout=timeout, check=False, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
            require(not monitored, 'monitored QEMU exited before the observation deadline')
            raw = result.stdout
        except subprocess.TimeoutExpired as exc:
            raw = exc.stdout or b''
    log = re.sub(rb'\x1b\[[0-9;?]*[ -/]*[@-~]', b'', raw).decode('ascii', 'replace').replace('\r', '')
    (ROOT / f'build/{prefix}-console.log').write_text(log)
    print(log[-1500:])
    cpu = (tmp / 'cpu.log').read_text()
    (ROOT / f'build/{prefix}-trace.log').write_text(cpu)
    require(not triad or complete, 'triad failed to reach the test CPU park; retained the complete log')
    require(not system or complete, 'SystemOS emulator failed; retained the complete log')
    require(not hid or complete, 'HID deadline or fatal path before monitor termination; retained the complete log')
    return log, cpu


def verify(log, cpu, report, symbols):
    match = re.search(r'DARWINBOOT: ARM64 va=(0x\w+) pa=(0x\w+) args=(0x\w+) entry=(0x\w+) owned=(0x\w+)', log)
    require(match and log.count('DARWINBOOT: ARM64 va=') == 1 and 'DARWINBOOT: loader v2 installed EL1' in log and
            'UNIXNU: menu: timeout, booting default 0' in log and 'UNIXNU: xnu: handing off 0 staged kext(s)' in log and
            'DARWINBOOT: command line: ' + report['args'] + '\n' in log and 'inputs validated; exiting boot services' in log,
            'loader handoff not reached')
    va, pa, args, entry, owned = (int(v, 16) for v in match.groups())
    require(va == int(report['base'], 16) and entry - pa == symbols['__start'] - va ==
            int(report['entry'], 16) - va and pa < args < pa + owned and owned == 512 << 20, 'loader layout')
    sequence = {entry: '__start (physical)', **{addr: name for name, addr in symbols.items()}}
    observed = []
    for block in cpu.split(' PC=')[1:]:
        pc = int(block.split()[0], 16)
        if pc not in sequence or sequence[pc] in observed:
            continue
        if pc == entry:
            require(f'X00={args:016x}' in block and 'EL1h' in block, 'entry boot_args or EL')
        elif pc == symbols['_arm_init']:
            require(f'X00={va + args - pa:016x}' in block and 'EL1t' in block, 'virtual boot_args or EL')
        observed.append(sequence[pc])
    print('executed checkpoints:', observed)
    require(observed[:2] == ['__start (physical)', '_arm_init'], 'no proof of physical entry and virtual arm_init')
    return observed


def boot_steps():
    return ['_arm_init', '_arm_vm_init', '_kernel_bootstrap_thread', '_source_corecrypto14_bootstrap', '_InitIOKit',
             '_OSRuntimeInitializeCPP', '_source_corecrypto14_start_once', '_img4_interface_register',
             '_image4_v2_interface_register', '_amfi_interface_register', '_trust_cache_runtime_init',
             '_load_static_trust_cache', '_machine_lockdown', '_StartIOKitMatching', '__ZN6ArmCpu5startEP9IOService',
             '_bsd_init', '_bsd_bufferinit', '_IOKitBSDInit', '_IOFindBSDRoot']


def check_runtime(cpu, image, report, symbols, observed, md):
    """Qualify only an observed TCG checkpoint. A panic during a positive case is never success."""
    steps = boot_steps()
    if md:
        steps += ['_mdevadd', '_mdevlookup', '_vfs_mountroot', '_mdevstrategy']
    if md == 'hfs':
        steps += ['_IOSecureBSDRoot', '_devfs_kernel_mount', '_bsdinit_task', '_load_init_program',
                  '_load_init_program_at_path', '_panic', '_panic_trap_to_debugger']
    require([name for name in observed if name in steps] == steps, 'missing or out-of-order BSD checkpoints')
    require(not (set(observed) - set(steps)) & {'_panic', '_panic_with_options', '_panic_trap_to_debugger',
            '_mdevadd', '_vfs_mountroot', '_IOSecureBSDRoot', '_load_init_program'}, 'unexpected mount or panic')

    def records(symbol):
        return [tuple(int(x, 16) for x in row) for row in re.findall(
            rf'^ PC={symbols[symbol]:016x} X00=(\w+) X01=(\w+)\nX02=(\w+) X03=(\w+)', cpu, re.MULTILINE)]

    if not md:
        return {'checkpoint': 'root search only'}
    mapping = records('_mdevadd')
    require(len(mapping) == 1 and mapping[0][0] == 0xffffffff and mapping[0][2:] == (MD_SIZE >> 12, 0) and
            int(report['base'], 16) + report['bytes'] <= mapping[0][1] << 12 <=
            int(report['base'], 16) + (512 << 20) - MD_SIZE and records('_mdevlookup')[0][0] == 0,
            'md0 memory range or unit')
    if md == 'blank':
        require(len(records('_IOFindBSDRoot')) >= 2, 'no evidence of retry after blank image')
        return {'checkpoint': 'blank md0 refused; root search retried'}
    require(md == 'hfs' and len(records('_vfs_mountroot')) == 1 and sha(image) == report['sha256'], 'HFS+ fixture')
    raw = image.read_bytes()

    def string(va):
        # The fileset verifier confirms VA == base + file offset for each outer segment.
        pos = va - int(report['base'], 16)
        require(0 <= pos < len(raw), 'non-static kernel argument')
        return raw[pos:raw.index(b'\0', pos, pos + 256)].decode('ascii')

    paths = [string(row[2]) for row in records('_load_init_program_at_path')]
    panics = [string(row[0]) for row in records('_panic')]
    require(paths == ['/usr/appleinternal/sbin/launchd.development', '/sbin/launchd'] and
            panics == ['Process 1 exec of %s failed, errno %d @%s:%d'], 'unexpected process 1 stop')
    return {'checkpoint': 'HFS+ md0 mounted; expected PID 1 exec failure', 'init_attempts': paths, 'panic': panics[0]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('workspace', type=Path)
    parser.add_argument('--ramfb', action='store_true')
    parser.add_argument('--fileset', action='store_true', help='use the C2 kernel collection and stock trust modules')
    parser.add_argument('--md0', choices=('blank', 'hfs'), help='TCG only: synthetic 16 MiB ramdisk, no userland')
    parser.add_argument('--cpu', choices=('max', 'cortex-a710', 'neoverse-v1', 'neoverse-n2'), default='cortex-a710')
    args = parser.parse_args()
    out = args.workspace.resolve() / 'out'
    prefix = ('kc' if args.fileset else 'c2') + ('-ramfb-' if args.ramfb else '-headless-') + args.cpu
    if args.md0:
        require(args.fileset, '--md0 requires --fileset')
        prefix += '-' + args.md0
    kernel = out / ('c2' if args.fileset else 'standalone') / 'mach.development.bcm2837'
    with tempfile.TemporaryDirectory() as work:
        tmp = Path(work).resolve()
        report = stage(tmp, out, args.fileset, args.md0)
        symbols = addresses(kernel, report.get('text_delta', 0))
        log, cpu = trace(tmp, symbols, args.ramfb, prefix, args.cpu)
        observed = verify(log, cpu, report, symbols)
        result = {'checkpoint': 'entry only'}
        if args.fileset:
            result = check_runtime(cpu, out / 'c2-fileset/kernel.macho', report, symbols, observed, args.md0)
        (ROOT / f'build/{prefix}.json').write_text(json.dumps({'sha256': report['sha256'], 'args': report['args'],
            'md': args.md0, 'md_sha256': report.get('md_sha256'), 'fileset': args.fileset, 'ramfb': args.ramfb,
            'cpu': args.cpu, 'observed': observed, 'efi': report['efi'], 'adt_keys': report['adt_keys'],
            'console_sha256': sha(ROOT / f'build/{prefix}-console.log'),
            'trace_sha256': sha(ROOT / f'build/{prefix}-trace.log'), **result}, indent=2) + '\n')
        print('PASS: TCG', result['checkpoint'], '; no userspace, Surface boot or deployment')


if __name__ == '__main__':
    main()
