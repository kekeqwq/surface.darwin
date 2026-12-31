"""Diskless QEMU virt: Darwin EL0, polled PL011 and a volatile APFS Data fixture.

Only builds the two local programs. No executable, disk, boot argument or
trust input is selectable. This is not an installer or a Surface payload.
"""
import argparse
import hashlib
import json
import os
import re
import selectors
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import apfs
import c2
import collection
import denali_smp_c2_tcg as smp
import virt_console
import virt_darwin_trace as trace
from adt import decode, normalized_adt
from denali_smp_xcall_tcg import checked_run
from r0 import require, sha
from sources import ROOT, check

PROFILE = apfs.PROFILE
INIT = '/usr/appleinternal/sbin/launchd.denali'
JOB = '/bin/denali-job'
PAYLOAD = 'synthetic/EFI/UniXNU/Payloads'
STOCK = '002db2e6ee9000c891bad43247bfa9c55ad6d3b2ee62e6c0b9e1965e78926da6'
PROGRAMS = {
    'init': ('db21c8d8a633ee3f39b37fd46c90e04ed41cbad11169960ab725ce6617b34069',
             '7d46305ffe1f698d491dc90247005c111b2d0b9b', INIT),
    'job': ('aebe0766e057d9be5a25b47c225aaca46f3fb806d284e361ca85ee25116b9df1',
            '2fa5fe813bfec6e10a7b21cb1a61d0c35c2e287c', JOB),
}
STORE_INIT = ('9a8cd70497a784f749a07516c82fe570ff220d7194a51b8a347b8b8a4a490811',
              '37893f066eab5b9bb1bcd2c7ca9369784d2b2a50', INIT)
CYCLE_INIT = ('87e2e1012097fca3cafd9f926966691876e10813e7daa45bf4a626bea99e3858',
              'b0edbf61bc2e7d9971ff99cf6e2bc4df95bb4c95', INIT)
RECOVER_INIT = ('56e20b913da17410d89bd19a39eda860a0074cbdf9ce3b6eb2a28fb4e6a8273b',
                'c6f3ab7561397c45b7a91928655ff7aa7aa7ff23', INIT)
BARRIER_INIT = ('8d44e496e8165201f0b89d066ae04ce423909dd4f25ed4359a338421c9d27ca0',
                'fce9a498ae5756176f8b0dfc647298029a2bf70b', INIT)
VIEW_INIT = ('dc73574bc4fef03fcb2e2373d5e7a760af384e91fa626f281319ab31a1b36ccf',
             'aaf8fc0a5261c198f80ff83aeb873bf5b31e6d87', INIT)
BIND_INIT = ('9aef3034195274a8ff7049481f994f288fe75b0e483e5fa057d8be45c8ea000b',
             'dc377321a62bd7e8d10ac617430567eb55046207', INIT)
PINS = {
    'fixture.json': '4e9db4e5724aa5c81612539b7480f0926b8fcbd67e9ef38ae285a32b9e681b51',
    'link.filelist': 'bad021109e238743de80a67a74abe718419fbb4c69e68de957ddafee210ac3b8',
    'link.argv.json': '1ac94c2dcb8dde627242a0a97f2becf78a72d14c6914fe36a89e6d5df31792c6',
    'virt_apfs.o.argv.json': '33a8c0b2343acec33541558ca2f497976ecebdd8a78fd8a4bd439072715c18ac',
    'verified.json': '4ded6699ea9713bd855aff8947e93eb1f33a3e1e84d832f6d79770be7184a48d',
    'bsd_init.o': 'e89b5afcfc0bb4b9743f79ac0e2e2eb22a6257004478672583e3688e8de05bbf',
    'kern_exec.o': '8f332da7fa48945553c1a3e4c085420324940c8707dc32ef955fa0bb85487416',
    'apfs_nostore.o': '19d713d34e73302d4c9abca62e57e72e85e8d979f0e1981cccd00cf17d28e698',
    'start_data_disk.inc': 'bb8a0713ab23ff3b053e2097f5e7ed9783b944be9958c412cc92fc9ed80a42ba',
}
LATE = ('f82488c81b4c9461f50e73335ca92336c81a7ea16d107ee1a265753d4298b5f3',
        '9ec79ebcbd22c4d7af42f17ed218f9a70a1ecbb47d9320ee490c3445f7ca1e50')
CASES = ('single', 'dual', 'foreign', 'stock')
SYMBOLS = (*apfs.POINTS, *smp.EXTRA, *smp.IRQ_SYMBOLS, '_pl011_uart_init', '_serial_keyboard_init', '_cnopen',
           '_cnread', '_cnwrite', '_exec_activate_image', '_exec_mach_imgact', '_load_machfile',
           '_load_unixthread', '_load_code_signature', '_ubc_cs_blob_add', '_load_dylinker',
           '_cs_invalid_page', '_execve', '_fork', '_pipe', '_dup2', '_wait4', '_exit', '_proc_exit',
           '_getpid', '_getppid', '_select', '_sysctl', '_open', '_read', '_write', '_fsync', '_unlink',
           '_getdirentries64', '_statfs64', '_os_reason_create', '_psignal_with_reason')


def program_pins(store, *, cycle=False, view=False, binding=False, barrier=False, recover=False):
    require(type(store) is type(cycle) is type(view) is type(binding) is bool and
            (store or not cycle) and not (store and view) and (view or not binding),
            'unknown init configuration')
    require(type(barrier) is bool and (not barrier or cycle), 'barrier requires cycle fixture')
    require(type(recover) is bool and (not recover or (store and not cycle)), 'independent read-only store only')
    if recover:
        return PROGRAMS | {'init': RECOVER_INIT}
    if barrier:
        return PROGRAMS | {'init': BARRIER_INIT}
    if view:
        return PROGRAMS | {'init': BIND_INIT if binding else VIEW_INIT}
    return PROGRAMS | {'init': CYCLE_INIT if cycle else STORE_INIT} if store else PROGRAMS


def check_programs(work, *, store=False, cycle=False, view=False, binding=False, barrier=False, recover=False):
    pcs = {}
    pins = program_pins(store, cycle=cycle, view=view, binding=binding, barrier=barrier, recover=recover)
    for role, (digest, cdhash, _) in pins.items():
        path = work/(role+'.macho')
        require(sha(path) == digest and path.is_file() and not path.is_symlink(), 'unexpected guest program: '+role)
        subprocess.run(['/usr/bin/codesign', '--verify', '--strict', path], check=True, timeout=15)
        lines = subprocess.check_output(['/usr/bin/codesign', '-d', '--verbose=4', path],
                                        stderr=subprocess.STDOUT, text=True, timeout=15).splitlines()
        require({'CDHash='+cdhash, 'Signature=adhoc', 'Identifier=org.denali.tcg.'+role,
                 'Hash choices=sha256', 'Page size=4096'} <= set(lines), 'guest signature: '+role)
        nm = c2.run('xcrun', 'nm', '-n', path)
        for name in ('start', 'receipt'):
            pc, = re.findall(rf'^([0-9a-f]{{16}}) T _{name}$', nm, re.MULTILINE)
            pcs[role+'_'+name] = int(pc, 16)
    require(len(set(pcs.values())) == 4, 'EL0 checkpoints overlap')
    return pcs


def programs(work, *, store=False, cycle=False, view=False, binding=False, barrier=False, recover=False):
    def run(*args):
        subprocess.run(args, cwd=work, check=True, timeout=45)

    flags = ['xcrun', 'clang', '-target', 'arm64-apple-macos15.0']
    run(*flags, '-c', ROOT/'probe/virt_user.S', '-o', 'entry.o')
    for role in program_pins(store, cycle=cycle, view=view, binding=binding, barrier=barrier, recover=recover):
        defines = ['-DDENALI_JOB'] if role == 'job' else []
        if role == 'init':
            if store:
                defines.append('-DDENALI_EL0_STORE')
            if cycle:
                defines.append('-DDENALI_EL0_CYCLE')
            if recover:
                defines.append('-DDENALI_EL0_RECOVER')
            if barrier:
                defines.append('-DDENALI_EL0_BARRIER')
            if view:
                defines.append('-DDENALI_EL0_VIEW')
            if binding:
                defines.append('-DDENALI_EL0_BIND')
        run(*flags, '-ffreestanding', '-fno-builtin', '-fno-stack-protector', '-fno-asynchronous-unwind-tables',
            '-fno-unwind-tables', '-fno-common', '-mgeneral-regs-only', '-Os', '-Wall', '-Wextra', '-Werror',
            *defines, '-c', ROOT/'probe/virt_init.c', '-o', role+'.o')
        run('xcrun', 'ld', '-arch', 'arm64', '-static', '-e', '_start', '-platform_version', 'macos', '15.0',
            '15.0', 'entry.o', role+'.o', '-o', role+'.static')
        run('xcrun', 'vtool', '-set-build-version', 'macos', '15.0', '15.0', '-replace', '-output', role+'.macho',
            role+'.static')
        run('/usr/bin/codesign', '--force', '--sign', '-', '--pagesize', '4096', '--identifier',
            'org.denali.tcg.'+role, role+'.macho')
    check_programs(work, store=store, cycle=cycle, view=view, binding=binding, barrier=barrier, recover=recover)


def development_bundle(stock, *, store=False, cycle=False, view=False, binding=False, barrier=False, recover=False):
    """Only the pinned static test programs, in a fourth, separate development module."""
    require(hashlib.sha256(stock).hexdigest() == STOCK, 'not the verified three-module input')
    pins = program_pins(store, cycle=cycle, view=view, binding=binding, barrier=barrier, recover=recover)
    body = b''.join(sorted(bytes.fromhex(cdhash)+bytes([2, 0, 0, 0]) for _, cdhash, _ in pins.values()))
    identifier = uuid.uuid5(uuid.NAMESPACE_URL, 'org.denali.tcg:'+body.hex())
    module = struct.pack('<I16sI', 2, identifier.bytes, 2)+body
    offsets = struct.unpack_from('<3I', stock, 4)
    result = struct.pack('<5I', 4, *(i+4 for i in offsets), len(stock)+4) + stock[16:] + module
    require(result[20:-len(module)] == stock[16:] and len(module) == 72, 'stock module mutation')
    return result


def root_image(work, src, dest):
    tmp = work/'md0'
    root = tmp/'root'
    (root/'System/Volumes/Data').mkdir(parents=True)
    for role, (_, _, target) in PROGRAMS.items():
        p = root/target.lstrip('/')
        p.parent.mkdir(parents=True)
        shutil.copyfile(work/(role+'.macho'), p)
        p.chmod(0o755)
    (root/'boot.id').write_bytes(os.urandom(16))
    raw = c2.fixture(tmp, 'hfs')
    (dest/'md0.hfs').write_bytes(raw)
    old = apfs.envelope(src)
    shutil.copyfile(src/'seed.bin', dest/'seed.bin')
    info = json.loads((src/'fixture.json').read_text())
    info['root_sha256'] = apfs.hash_bytes(raw)
    (dest/'fixture.json').write_text(json.dumps(info, indent=2)+'\n')
    require(apfs.envelope(dest) == raw + old[c2.MD_SIZE:], 'APFS input must be identical')
    (dest/'apfs_fixture.h').write_text(apfs.header(dest))


def apfs_inputs(out):
    src = out/PROFILE
    for name, digest in PINS.items():
        require(sha(src/name) == digest, 'APFS input drift: '+name)
    require(json.loads((src/'verified.json').read_text())['probe'] == {p: sha(ROOT/'probe'/p) for p in apfs.PROBES},
            'volatile APFS probes changed')
    units = apfs.members(out)
    require(tuple(sha(p) for p in units[:2]) == LATE, 'RamBlock inputs changed')
    return units[:2]


def build(out, work):
    """Reuse the audited no-store APFS arm. Rebind the *whole* new envelope, not just its seed."""
    src, dest, tree = out/PROFILE, work/PROFILE, out/'tree'
    units = apfs_inputs(out)
    programs(work)
    dest.mkdir()
    (work/'tree').symlink_to(tree, target_is_directory=True)
    root_image(work, src, dest)
    for name in ('start_data_disk.inc', 'bsd_init.o', 'kern_exec.o', 'apfs_nostore.o'):
        shutil.copyfile(src/name, dest/name)
    link_variant(out, work, PROFILE, 'libDenaliVirtApfs.a', [*units, dest/'virt_apfs.o', dest/'apfs_nostore.o'])


def link_variant(out, work, profile, library, members, *, replacements=()):
    src, dest, tree = out/profile, work/profile, out/'tree'
    uart = virt_console.compile_uart(out, dest)

    def relocated(name):
        return (src/name).read_text().replace('/private/tmp/denali-xsn4s0os/out/', str(out)+'/').replace(
            str(src)+'/', str(dest)+'/').replace('"'+str(src)+'"', '"'+str(dest)+'"')

    args = json.loads(relocated('virt_apfs.o.argv.json'))
    require(args[args.index('-o')+1] == str(dest/'virt_apfs.o') and args[args.index('-MF')+1] == str(dest/'virt_apfs.d')
            and str(dest) in args and str(ROOT/'probe/virt_apfs.cpp') in args, 'wrong RamBlock unit')
    checked_run(args, tree/virt_console.OBJ/'iokit/DEVELOPMENT', dest/'ramblock.log', 90)
    archive = dest/library
    subprocess.run(['xcrun', 'ar', 'rcs', archive, *members],
                   env=dict(os.environ, ZERO_AR_DATE='1'), check=True, timeout=60)
    files = relocated('link.filelist').splitlines()
    for old, new in (uart, *replacements):
        require(files.count(str(old)) == 1 and new.parent == dest and new.name == old.name, 'replacement drift')
        files[files.index(str(old))] = str(new)
    require(all(Path(p).is_file() for p in files), 'APFS link list drift')
    (dest/'link.filelist').write_text('\n'.join(files)+'\n')
    link = json.loads(relocated('link.argv.json'))
    native = dest/'mach.development.bcm2837'
    require(link[link.index('-o')+1] == str(native) and str(dest/'link.filelist') in link and
            '-Wl,-force_load,'+str(archive) in link, 'APFS link output or archive drift')
    checked_run(link, tree, dest/'link.log', 120)
    seal = tree/'scripts/seal-source-crypto-kernel.py'
    require(sha(seal) == sha(check('core')/'scripts'/seal.name), 'source sealer drift')
    subprocess.run([sys.executable, '-B', seal, native], cwd=tree, env=apfs.runtime.environment(), check=True, timeout=90)
    collection.build(work, profile, *collection.inputs(False))


def stage(tmp, work, case):
    require(case in CASES, 'unknown guest')
    pcs = check_programs(work)
    report = c2.stage(tmp, work, True, apfs_case='foreign' if case == 'foreign' else 'match',
                      virt_smp=case == 'dual', virt_init=True)
    attach_console(tmp, report, stock=case == 'stock')
    kernel = work/PROFILE/'mach.development.bcm2837'
    symbols = c2.addresses(kernel, report['text_delta'], SYMBOLS)
    return report, symbols, pcs


def attach_console(tmp, report, *, stock=False, store=False, cycle=False, view=0, binding=False, barrier=False, recover=False):
    require(type(recover) is bool and (not recover or (store and not cycle and not stock)), 'reader init scope')
    require(type(barrier) is bool and (not barrier or (store and cycle and not stock)), 'barrier init scope')
    require(type(binding) is bool and (not binding or view), 'binding requires the isolated view fixture')
    require(type(view) is int and 0 <= view <= 4 and (not view or not (store or cycle or stock)), 'invalid view mode')
    require((report['profile'], store) in ((PROFILE, False), ('virt-commit', True)), 'wrong guest profile')
    payload = tmp/PAYLOAD
    trust = payload/'kernel.macho.trustcache'
    require(collection.verify_bundle(trust)['trust_sha256'] == report['trust_sha256'] == STOCK, 'trust provenance')
    if not stock:
        trust.write_bytes(development_bundle(trust.read_bytes(), store=store, cycle=cycle, view=bool(view),
                                             binding=binding, barrier=barrier, recover=recover))
    report['guest_trust_sha256'] = sha(trust)
    adt = payload/'kernel.macho.adt'
    adt.write_bytes(virt_console.add_uart(adt.read_bytes()))
    report['adt_normalized_sha256'] = apfs.hash_bytes(normalized_adt(adt.read_bytes()))
    config = payload.parent/'unixnu.toml'
    suffix = 'initrd = "Payloads/scratch.bin"\n'
    require(config.read_text() == c2.CONFIG.format(args=report['args'])+suffix and
            report['args'].split().count('serial=0') == 1, 'unexpected md0 menu')
    report['args'] = report['args'].replace('serial=0', 'serial=3 serial-device-name=uart')+' launchdsuffix=denali'
    if view:
        report['args'] += f' tcgbind={view}' if binding else f' tcgview={view}'
    if store:
        # Keep the complete argument echo inside the firmware's print buffer.
        report['args'] = report['args'].replace('-noprogress ', '')
        if cycle:
            report['args'] += ' tcgp=1'
    config.write_text(c2.CONFIG.format(args=report['args']).replace('(no userspace)', '(private test init)')+suffix)


def command(tmp, report, symbols, pcs, dual, *, trace):
    require('QEMU_SHARE' not in os.environ, 'firmware override not permitted')
    cmd = c2.tcg_args(tmp, True, 1024)
    firmware = cmd[0].parents[1]/'share/qemu/edk2-aarch64-code.fd'
    require(sha(cmd[0]) == smp.QEMU_SHA and
            sha(firmware) == '47765fe344818cbc464b1c14ae658fb4b854f5c2ceffa982411731eb4865594d' and
            sha(tmp/'vars.fd') == 'b3b855c5a80310168051164986855692d1bdb06e67619856177965cd87c6774f',
            'use the pinned QEMU and firmware')
    if dual:
        cmd[cmd.index('-smp')+1] = '2,sockets=1,clusters=1,cores=2,threads=1'
    cmd[cmd.index('-cpu')+1] = 'cortex-a710,cntfrq=19200000'
    if trace:
        entry = 0x48004000+symbols['__start']-int(report['base'], 16)
        filters = ','.join(f'{x:#x}+4' for x in (entry, *symbols.values(), *pcs.values()))
        cmd.extend(['-d', 'cpu,nochain', '-dfilter', filters, '-D', 'cpu.log'])
        for event in ('arm_psci_call', *smp.IRQ_TRACES):
            cmd.extend(['-trace', 'enable='+event])
    return cmd


def session(tmp, cmd, case, nonce):
    # In interactive mode the host only forwards lines to a private serial
    # pipe. No monitor, network, shared folder or arguments parsed as paths.
    interactive = nonce is None
    requests = iter(()) if case == 'stock' or interactive else iter(trace.commands(nonce))
    exchange(tmp, cmd, requests, interactive=interactive, reject=case == 'stock')


def exchange(tmp, cmd, requests, *, interactive=False, reject=False, shutdown=False, readback=False):
    require(type(readback) is bool and (not readback or (not interactive and not reject and
            (shutdown or '-no-reboot' in cmd))), 'post-flush readback only in scripted fixtures')
    pending = bytearray()
    with selectors.DefaultSelector() as selector, subprocess.Popen(
            cmd, cwd=tmp, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as guest:
        try:
            selector.register(guest.stdout, selectors.EVENT_READ)
            end = time.monotonic()+(240 if shutdown or readback else 120)
            with (tmp/'serial.log' if not interactive else Path(os.devnull)).open('wb') as log:
                while time.monotonic() < end:
                    if not selector.select(1):
                        continue
                    chunk = os.read(guest.stdout.fileno(), 65536)
                    if not chunk and shutdown:
                        require(next(requests, None) is None and guest.wait(timeout=8) == 0,
                                'incomplete requests or abnormal QEMU exit')
                        return guest.pid
                    require(chunk, 'QEMU exited before completing the console session')
                    log.write(chunk)
                    if interactive:
                        sys.stdout.buffer.write(chunk)
                        sys.stdout.buffer.flush()
                    pending.extend(chunk)
                    require(len(pending) < 1 << 20 and b'boot refused:' not in pending and
                            b'firmware retained' not in pending, 'unexpected guest startup')
                    if b'panic(cpu' in pending:
                        require(reject, 'unexpected XNU panic')
                        return guest.pid
                    if trace.PROMPT.encode() not in pending:
                        continue
                    require(not reject, 'unexpected PID 1 execution with stock modules')
                    if shutdown or readback:
                        log.flush()
                    if interactive:
                        line = sys.stdin.readline()
                        if not line or line.rstrip('\r\n') == ':quit':
                            return guest.pid
                        line = line.rstrip('\r\n')
                        if not re.fullmatch('[ -~]{0,95}', line):
                            print('Use up to 95 printable ASCII characters.')
                            line = ''
                    else:
                        line = next(requests, None)
                        if line is None:
                            require(not shutdown, 'unexpected prompt instead of guest shutdown')
                            return guest.pid
                    guest.stdin.write(line.encode('ascii')+b'\r')
                    guest.stdin.flush()
                    pending.clear()
                    # With icount the stock shutdown notification can take
                    # substantially longer than a serial request. Bound it;
                    # never turn a timeout or host termination into success.
                    timeout = 180 if readback and (line.startswith('put ') or line in ('get', 'drop', 'empty')) else 20
                    end = time.monotonic()+({'restart': 480 if readback else 420, 'off': 300}.get(line, timeout)
                                            if shutdown else timeout)
                raise TimeoutError('no PL011 prompt or expected guest outcome')
        finally:
            if guest.poll() is None:
                guest.terminate()
            try:
                guest.wait(timeout=8)
            except subprocess.TimeoutExpired:
                guest.kill()
                guest.wait()


def hashes(tmp):
    fat = tmp/'synthetic'
    files = {str(p.relative_to(fat)): sha(p) for p in fat.rglob('*') if p.is_file() and not p.is_symlink()}
    require(len(files) == 7 and not any(p.is_symlink() for p in fat.rglob('*')), 'unexpected synthetic EFI tree')
    # Compare every byte except firmware entropy. Check each actual seed separately.
    files['EFI/UniXNU/Payloads/kernel.macho.adt'] = apfs.hash_bytes(normalized_adt((tmp/PAYLOAD/'kernel.macho.adt').read_bytes()))
    return files


def inspect(tmp, metadata):
    report, symbols, pcs, nonce = metadata
    case = tmp.name
    log = (tmp/'serial.log').read_bytes().decode('ascii', 'replace').replace('\r', '')
    raw = (tmp/'cpu.log').read_text()
    boot_id = (tmp.parent.parent/'md0/root/boot.id').read_bytes()
    result = trace.inspect(log, raw, report, symbols, pcs, boot_id, case, nonce, INIT)
    adt = (tmp/PAYLOAD/'kernel.macho.adt').read_bytes()
    require(apfs.hash_bytes(normalized_adt(adt)) == report['adt_normalized_sha256'], 'staged ADT drift')
    return result | {'efi_tree_normalized': hashes(tmp), 'adt_sha256': apfs.hash_bytes(adt),
                     'seed_sha256': apfs.hash_bytes(decode(adt)['/chosen']['random-seed']),
                     'capture': {f: sha(tmp/f) for f in ('serial.log', 'cpu.log', 'run.json')}}


def compare(cases):
    require(set(cases) == set(CASES), 'missing control arm')
    smp.verify_pair(cases)
    smp.verify_irq(cases)
    require(len({arm['seed_sha256'] for arm in cases.values()}) == 4, 'repeated guest entropy')
    reference = cases['single']['efi_tree_normalized']
    base = 'EFI/UniXNU/'
    config = base+'unixnu.toml'
    deltas = {'dual': {config, base+'Payloads/kernel.macho.adt'}, 'foreign': {config},
              'stock': {base+'Payloads/kernel.macho.trustcache'}}
    for name, changes in deltas.items():
        files = cases[name]['efi_tree_normalized']
        require(files.keys() == reference.keys() and {k for k in reference if reference[k] != files[k]} == changes,
                'unexpected guest input differences: '+name)
    require(len({cases[name]['commands'][-2] for name in ('single', 'dual', 'foreign')}) == 3,
            'serial challenges must differ')


def exercise(work, *, replay=None):
    run = replay or Path(tempfile.mkdtemp(prefix='ledger-', dir=work))
    print('ledger:', run, flush=True)
    cases = {}
    if not replay:
        # Stage serially (c2 installs a module), then run at most two isolated VMs at a time.
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = []
            for case in CASES:
                tmp = run/case
                tmp.mkdir()
                inputs = stage(tmp, work, case)
                cmd = command(tmp, *inputs, case == 'dual', trace=True)
                nonce = os.urandom(4).hex()
                record = {'inputs': [*inputs, nonce], 'argv': list(map(str, cmd))}
                (tmp/'run.json').write_text(json.dumps(record, indent=2)+'\n')
                futures.append(pool.submit(session, tmp, cmd, case, nonce))
            for future in futures:
                future.result()
    for case in CASES:
        tmp = run/case
        saved = json.loads((tmp/'run.json').read_text())
        if replay:
            with tempfile.TemporaryDirectory(dir=work) as w:
                fresh = Path(w)
                inputs = stage(fresh, work, case)
                cmd = command(fresh, *inputs, case == 'dual', trace=True)
                require(saved['inputs'][:3] == list(inputs) and saved['argv'] == list(map(str, cmd)) and
                        hashes(fresh) == hashes(tmp), 'staged replay drift: '+case)
        cases[case] = inspect(tmp, saved['inputs'])
        print(case, cases[case]['status'], 'EL0:', cases[case]['el0'], flush=True)
    compare(cases)
    content = json.dumps(cases, sort_keys=True, indent=2)+'\n'
    if replay:
        require((run/'verified.json').read_text() == content, 'replay evidence changed')
    else:
        with (run/'verified.json').open('x') as f:
            f.write(content)
    print('verified:', sha(run/'verified.json'))


def screen_session(work, *, replay=None):
    import virt_darwin_screen as screen

    run = replay or Path(tempfile.mkdtemp(prefix='screen-', dir=work))
    print('screen:', run, flush=True)
    tmp = run/'dual'
    if replay:
        saved = json.loads((tmp/'run.json').read_text())
        with tempfile.TemporaryDirectory(dir=work) as w:
            fresh = Path(w)
            inputs = stage(fresh, work, 'dual')
            cmd = screen.capture_args(command(fresh, *inputs, True, trace=True))
            require(saved['inputs'][:3] == list(inputs) and saved['argv'] == list(map(str, cmd)) and
                    hashes(fresh) == hashes(tmp), 'screen staging drift')
    else:
        tmp.mkdir(mode=0o700)
        inputs = stage(tmp, work, 'dual')
        cmd = screen.capture_args(command(tmp, *inputs, True, trace=True))
        nonce = os.urandom(4).hex()
        saved = {'inputs': [*inputs, nonce], 'argv': list(map(str, cmd))}
        (tmp/'run.json').write_text(json.dumps(saved, indent=2)+'\n')
        screen.capture(tmp, cmd, trace.commands(nonce), exchange)
    result = inspect(tmp, saved['inputs'])
    frames, png = screen.verify(tmp, work, result['commands'])
    content = json.dumps(result | {'frames': frames, 'png_sha256': apfs.hash_bytes(png)},
                         sort_keys=True, indent=2)+'\n'
    if replay:
        require((run/'verified.json').read_text() == content and (run/'console.png').read_bytes() == png,
                'screen replay drift')
    else:
        (run/'console.png').write_bytes(png)
        (run/'verified.json').write_text(content)
    print(len(frames), 'verified GOP text frames:', run/'console.png')
    print('verified:', sha(run/'verified.json'))


def private_work(path):
    work = path.resolve(strict=True)
    require(work.parent == ROOT/'build' and work.name.startswith('darwin-system-') and
            work.stat().st_uid == os.geteuid() and work.stat().st_mode & 0o777 == 0o700, 'not a private TCG build')
    return work


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--build', type=Path, metavar='WORKSPACE', help='build and exercise four QEMU guests')
    mode.add_argument('--exercise', type=Path, metavar='BUILD', help='repeat with fresh guests')
    mode.add_argument('--replay', type=Path, metavar='LEDGER', help='restage and recheck logs without booting')
    mode.add_argument('--console', type=Path, nargs='?', const=Path('.'), metavar='BUILD',
                      help='interactive dual-vCPU guest (default: recorded build); :quit stops QEMU')
    mode.add_argument('--capture', action='store_true', help='headless dual guest: verify GOP pixels at each prompt')
    mode.add_argument('--screen-replay', type=Path, metavar='CAPTURE', help='verify the saved frames and CPU log offline')
    mode.add_argument('--views', type=Path, metavar='WORKSPACE', help='build and test four read-only lookup modes')
    mode.add_argument('--view-replay', type=Path, metavar='LEDGER', help='verify saved read-only lookup guests offline')
    mode.add_argument('--ec0', type=Path, metavar='WORKSPACE', help='diskless XNU instruction and GOP calibration')
    mode.add_argument('--ec0-replay', type=Path, metavar='LEDGER', help='verify four XNU calibration captures offline')
    mode.add_argument('--ec0-phase', type=Path, metavar='WORKSPACE', help='local instruction before or after dispatch')
    mode.add_argument('--phase-replay', type=Path, metavar='LEDGER', help='verify four dispatch placement captures')
    mode.add_argument('--bindings', type=Path, metavar='WORKSPACE', help='test synthetic Preboot mounts under root union')
    mode.add_argument('--bind-replay', type=Path, metavar='LEDGER', help='replay the diskless Preboot test')
    mode.add_argument('--window', action='store_true', help='Mac Cocoa display; still enter commands in this terminal')
    args = parser.parse_args()
    require(os.geteuid() != 0 and shutil.disk_usage(ROOT).free > 12 << 30, 'non-root and 12 GiB free required')
    os.umask(0o077)
    if args.ec0 or args.ec0_replay or args.ec0_phase or args.phase_replay:
        import denali_ec0_tcg
        denali_ec0_tcg.run(args.ec0 or args.ec0_phase, args.ec0_replay or args.phase_replay,
                           phase=bool(args.ec0_phase or args.phase_replay))
    elif args.views or args.view_replay or args.bindings or args.bind_replay:
        import virt_darwin_view
        virt_darwin_view.run(args.views or args.bindings, args.view_replay or args.bind_replay,
                             binding=bool(args.bindings or args.bind_replay))
    elif args.build:
        work = Path(tempfile.mkdtemp(prefix='darwin-system-', dir=ROOT/'build'))
        print(work, flush=True)
        build(args.build.resolve(strict=True)/'out', work)
        exercise(work)
    elif args.exercise:
        exercise(private_work(args.exercise))
    elif args.replay:
        run = args.replay.resolve(strict=True)
        require(run.name.startswith('ledger-'), 'unexpected replay directory')
        exercise(private_work(run.parent), replay=run)
    elif args.screen_replay:
        run = args.screen_replay.resolve(strict=True)
        require(run.name.startswith('screen-'), 'not a screen capture')
        screen_session(private_work(run.parent), replay=run)
    else:
        if args.capture or args.window or args.console == Path('.'):
            recorded = json.loads((ROOT/'evidence/darwin-console-tcg.json').read_text())
            work = private_work(ROOT/recorded['build'])
            require(sha(work/(PROFILE+'-fileset')/'kernel.macho') == recorded['fileset_sha256'] and
                    sha(work/PROFILE/'md0.hfs') == recorded['root_sha256'] and
                    sha(work/PROFILE/'seed.bin') == recorded['apfs_encoded_sha256'],
                    'recorded guest build changed')
        else:
            work = private_work(args.console)
        if args.capture:
            screen_session(work)
            return
        print('Private dual-vCPU Darwin fixture. Data is volatile. Type :quit to stop QEMU.', flush=True)
        with tempfile.TemporaryDirectory(dir=work) as w:
            tmp = Path(w)
            cmd = command(tmp, *stage(tmp, work, 'dual'), True, trace=False)
            if args.window:
                require(sys.platform == 'darwin' and sys.stdin.isatty(), 'local Mac terminal required')
                cmd[cmd.index('-display')+1] = 'cocoa'
                print('Type here, not in the display window. No guest keyboard or mouse.', flush=True)
            session(tmp, cmd, 'dual', None)


if __name__ == '__main__':
    main()
