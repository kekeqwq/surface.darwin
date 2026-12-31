"""Diskless C2 comparison with the field loader, publication and return objects; no board media."""
import argparse
import contextlib
import hashlib
import json
import os
import re
import select
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

import c2
import denali_ec0_field as base_field
import denali_ec0_tcg as cal
import denali_method_tcg as method
import denali_return as field
import denali_return_pins as pins
import virt_console
from denali_ec0_control import checksum
from denali_return_record import STEPS, packet
from r0 import require, sha
from sources import ROOT, check

OUT = base_field.OUT
TARGET = ROOT/'build/denali-return-nozon9ot'/field.PROFILE
UNITS = {
    'OSKext.cpo': ('libkern', TARGET, 'b74c776434f220b58a2d16c8a4b69c9e739282c6be151ea221df29b66eb91151'),
    'interface.o': ('libkern', field.BASE, '3d90f127180f45b1343f389aaad7487a7908d7cb774e6d446530e0cb3d1423d0'),
    'image4_v2.o': ('libkern', field.BASE, 'bb7705e660ccee6fb87ebdc992aa3844b0790600eaa7b2e906c295e5c553c6d2'),
    'bootstrap.cpo': ('libsa', base_field.OLD, '2e528ebbd73912e4ea76127a9e2fe1a86995fb836097cad6c7477691be3289df'),
    'mac_base.o': ('security', base_field.OLD, 'b034770fae06766c41b341a2a4b3992ebef644d0ec636ce3a09ac6eb06a016e4'),
    'return.o': (None, TARGET, '2af34d471d0f26ac653412c48cb0d06613463072ff63d1cb9dabd251ba0d0df1'),
}
CASES = ('omitted', 'appended')
MARK, SAVE, NOTE = '_denali_startup_mark', '_denali_return_save', '_denali_return_note'
DRAW, REPORT, STOP = '_denali_return_draw', '_denali_sim_report', '_denali_sim_stop'
POINTS = (MARK, SAVE, NOTE, DRAW, REPORT, STOP, '_denali_dispatch_arm', '_denali_dispatch_disarm',
          '_mac_policy_initmach', method.TRAP, method.PUT)


def build():
    require(sha(TARGET.parent/(field.PROFILE+'-fileset/kernel.macho')) == pins.IMAGE and
            sha(TARGET/'startup.c') == '1928b41c5ee58dbcd9c0c888b49300b8504ae6bb05592626a284b824b22848c8' and
            sha(TARGET/'startup.argv.json') == '61f4433b8fdcba47e14045cf2a2c40aedef14b838dfc7cec9dcfe276368242ec',
            'wrong field build')
    work = Path(tempfile.mkdtemp(prefix='denali-return-sim-', dir=ROOT/'build'))
    print(work, flush=True)
    dest = work/'c2'
    dest.mkdir()
    (work/'tree').symlink_to(OUT/'tree', target_is_directory=True)
    env = dict(base_field.runtime.environment(), ZERO_AR_DATE='1')
    uart, private = virt_console.compile_uart(OUT, dest)
    replacements = {uart: private}
    for name, (lib, src, digest) in UNITS.items():
        require(sha(src/name) == digest, 'changed observer: '+name)
        shutil.copyfile(src/name, dest/name)
        if lib:
            replacements[base_field.OBJ/lib/'DEVELOPMENT'/name] = dest/name
    # Only this C2 sibling substitutes virt physBase and a RAM bank. The board image
    # keeps the original early virt stop and has no denali_sim_* symbols.
    src = (TARGET/'startup.c').read_text()
    require(src.count('0x880004000ULL') == 2, 'other field guard')
    src = src.replace('0x880004000ULL', '0x48004000ULL')
    decl = 'extern bool denali_vm_mark(const boot_args *, unsigned);'
    src = field.one(src, decl, decl+'\n#include "denali_return_sim.inc"')
    site = 'if (step == 46) { for (;;) __asm__ volatile("wfe"); }'
    src = field.one(src, site, site.replace('{ for', '{ denali_sim_stop(step); for'))
    (dest/'startup.c').write_text(src)
    args = json.loads((TARGET/'startup.argv.json').read_bytes())
    args[2:5] = [str(dest/'startup.c'), '-o', str(dest/'startup.o')]
    args[-1:] = ['-iquote', str(ROOT/'probe'), '-DDENALI_RETURN_SIM=1', f'-ffile-prefix-map={dest}=/denali/return-sim']
    field.execute(dest, 'startup', args, base_field.OBJ/'osfmk/DEVELOPMENT', env)
    replacements[base_field.OBJ/'osfmk/DEVELOPMENT/startup.o'] = dest/'startup.o'
    base = OUT/'c2'
    files = (base/'link.filelist').read_text().replace(base_field.entry.OLD, str(OUT.parent)+'/').splitlines()
    for old, obj in replacements.items():
        require(obj.name == old.name and files.count(str(old)) == 1 and obj.parent == dest, 'not the fixed C2 objects')
        files[files.index(str(old))] = str(obj)
    files.append(str(dest/'return.o'))
    for obj in (*replacements.values(), dest/'return.o'):
        require(not obj.is_symlink() and obj.stat().st_nlink == 1, 'not a private object')
        os.utime(obj, (1577836800, 1577836800))
    (dest/'link.filelist').write_text('\n'.join(files)+'\n')
    args = json.loads((base/'link.argv.json').read_text().replace(base_field.entry.OLD, str(OUT.parent)+'/'))
    args = [a.replace(f'{base}/', f'{dest}/') for a in args]+[f'-Wl,-oso_prefix,{work}/']
    kernel = dest/'mach.development.bcm2837'
    require(args[args.index('-o')+1] == str(kernel) and str(dest/'link.filelist') in args, 'private C2 link required')
    field.execute(dest, 'link', args, OUT/'tree', env)
    seal = OUT/'tree/scripts/seal-source-crypto-kernel.py'
    require(sha(seal) == sha(check('core')/'scripts'/seal.name), 'sealer drift')
    subprocess.run([field.sys.executable, '-B', seal, kernel], cwd=OUT/'tree', env=env, check=True, timeout=120)
    base_field.collection.build(work, 'c2', *base_field.collection.inputs(False))
    for item in ('c2-fileset/kernel.macho', 'c2/mach.development.bcm2837', 'c2/startup.c'):
        print(item, sha(work/item), flush=True)
    return work


WORK = ROOT/'build/denali-return-sim-uhrp8o_4'
IMAGE = 'cda04540b2b0a4ac3ba9b7af2e0f213186c4ae375aec2a0079394be3ed5b11e3'


def qualify():
    require(cal.private(WORK) and sha(WORK/'c2-fileset/kernel.macho') == IMAGE != pins.IMAGE and
            sha(WORK/'c2/mach.development.bcm2837') == '79de6b8f2e1ab00895df60b5eb70482de84111130aee32b926de0a01521a82a0' and
            sha(WORK/'c2/startup.c') == '9d8f45557cd2f2a3a8d8014a68fb2e496b67faeb1d6c0ad329e3033159b25f61' and
            sha(ROOT/'probe/denali_return_sim.inc') == 'bc0f81ea8fedbd89b7c6e4e4f747b7e7e35d7a2b5a4be5d1491b7e388e875be4' and
            all(sha(WORK/'c2'/name) == sha(src/name) == pin for name, (_, src, pin) in UNITS.items()), 'simulation drift')
    method.profile()


def stage(d, case):
    require(case in CASES, 'only the fixed comparison')
    report = c2.stage(d, WORK, True)
    require(report['profile'] == 'c2' and report['sha256'] == IMAGE and report['trust_sha256'] == cal.guest.STOCK and
            report['args'] == c2.ARGS and report['adt_keys'] == ['TrustCache'] and report['members'] == 80 and
            report['branches'] == report['missing'] == report['stubbed'] == 0 and report['bytes'] == 0x8804000 and
            report['entry'] == '0xfffffff00bb97488', 'not the pinned diskless C2 profile')
    path = d/'synthetic'/method.TREE
    path.write_bytes(method.project(virt_console.add_uart(path.read_bytes()), case))
    menu = path.parent.parent/'unixnu.toml'
    require(menu.read_text() == c2.CONFIG.format(args=c2.ARGS), 'unknown menu')
    report['args'] = c2.ARGS.replace('serial=0', 'serial=3 serial-device-name=uart')
    menu.write_text(c2.CONFIG.format(args=report['args']))
    symbols = c2.addresses(WORK/'c2/mach.development.bcm2837', report['text_delta'], POINTS)
    args = cal.guest.command(d, report, symbols, {}, False, trace=True)
    args.extend(['-icount', 'shift=3,align=off,sleep=on'])
    args[args.index('stdio')] = 'file:serial.log'
    return {'report': report, 'symbols': symbols, 'argv': list(map(str, args))}


def capture(d, rec):
    targets = [f' PC={rec["symbols"][name]:016x} '.encode() for name in (STOP, method.PUT)]
    with (contextlib.closing(select.kqueue()) as events, (d/'cpu.log').open('xb') as cpu,
          (d/'qemu.log').open('xb') as log):
        events.control([select.kevent(cpu.fileno(), filter=select.KQ_FILTER_VNODE,
                                      flags=select.KQ_EV_ADD | select.KQ_EV_CLEAR, fflags=select.KQ_NOTE_WRITE)], 0)
        with subprocess.Popen(rec['argv'], cwd=d, stdin=subprocess.DEVNULL, stdout=log, stderr=log) as vm:
            try:
                deadline = time.monotonic()+175
                tail, n = b'', 0
                with (d/'cpu.log').open('rb') as stream:
                    while time.monotonic() < deadline:
                        require(vm.poll() is None and os.fstat(cpu.fileno()).st_size < 12 << 20 and
                                shutil.disk_usage(d).free > 11 << 30, 'unexpected exit or budget exceeded')
                        if not events.control(None, 1, 3):
                            continue
                        chunk = tail+stream.read()
                        n += chunk.count(targets[1])
                        if targets[0] in chunk or n >= len(method.MESSAGE):
                            return vm.pid
                        tail = chunk[1-len(targets[1]):]
                raise TimeoutError('no return stop or original panic message')
            finally:
                if vm.poll() is None:
                    vm.terminate()
                try:
                    vm.wait(timeout=6)
                except subprocess.TimeoutExpired:
                    vm.kill()
                    vm.wait()


def create():
    qualify()
    ledger = Path(tempfile.mkdtemp(prefix='ledger-', dir=WORK))
    print(ledger, flush=True)
    for case in CASES:
        d = ledger/case
        d.mkdir()
        rec = stage(d, case)
        rec['qemu_pid'] = capture(d, rec)
        (d/'run.json').write_text(json.dumps(rec, indent=2)+'\n')
        print(case, rec['qemu_pid'], flush=True)
    return ledger


def files(d):
    root = d/'synthetic'
    require(not root.is_symlink() and not any(p.is_symlink() for p in root.rglob('*')), 'linked input')
    digests = {str(p.relative_to(root)): sha(p) for p in root.rglob('*') if p.is_file()}
    require(len(digests) == 6 and digests[method.TREE[:-4]] == IMAGE and
            digests[method.TREE[:-4]+'.trustcache'] == cal.guest.STOCK, 'wrong EFI inputs')
    digest = hashlib.sha256(cal.guest.normalized_adt((root/method.TREE).read_bytes())).hexdigest()
    return digests | {method.TREE: digest}


def records(cpu, symbols):
    lookup = {v: k for k, v in symbols.items()}
    require(len(lookup) == len(symbols) and set(symbols) == set(c2.STAGES).union(POINTS), 'unexpected PC set')
    lookup[0x4cb97488] = 'entry'
    result = []
    for block in cpu.split(' PC=')[1:]:
        pc = int(block[:16], 16)
        state = re.findall(r'^PSTATE=([0-9a-f]{16}) .*? (EL\d[th]) ', block, re.MULTILINE)
        regs = re.findall(r'\bX0([0-7])=([0-9a-f]{16})\b', block)
        require(pc in lookup and (lookup[pc] == 'entry') == (not result) and len(state) == 1 and
                state[0][1] == ('EL1t' if result else 'EL1h') and ''.join(k for k, _ in regs) == '01234567', 'CPU trace')
        result.append((lookup[pc], [int(v, 16) for _, v in regs], int(state[0][0], 16) & 0x3df))
    require(result and len(result) == cpu.count('PC=') == cpu.count('PSTATE='), 'partial CPU log')
    return result


def check_records(rows, case, log):
    good = case == 'appended'
    require(case in CASES, 'wrong arm')
    arm, disarm = '_denali_dispatch_arm', '_denali_dispatch_disarm'
    watch = set(POINTS).union(c2.boot_steps()[7:], ('_panic', '_panic_with_options', '_panic_trap_to_debugger'))
    path, packets, notes = [], [], []
    for i, (name, r, psr) in enumerate(rows):
        if name == NOTE:
            require(i > 0 and rows[i-1][0] == MARK and rows[i-1][1][0] == r[0] and psr == 0x3c4, 'unpaired load note')
            notes.append(r[0])
        elif name in watch:
            path.append(r[0] if name == MARK else name)
        if name == disarm:
            require(r[0] == 0 and psr == 0x204, 'nonzero original dispatch return')
        elif name == SAVE:
            require(r[:2] == [0, 11] and psr == 0x204, 'return sample mismatch')
        elif name == STOP:
            require(r[0] == 46 and psr == 0x204 and i == len(rows)-1, 'not the post-restore terminal stop')
        elif name == REPORT:
            words = r[1:4]
            record = packet(*words)
            expected = 11 if r[0] == 111 else 15
            draw, args, state = rows[i-1]
            require(draw == DRAW and args[1:3] == [r[0], r[4]] and state == psr == 0x3c4 and
                    record['step'] == r[0] and record['phase_on_return'] == 11 and record['result_u32'] == 0 and
                    record['phase'] == r[4] == expected and words[0] & 65535 == (1 if expected == 11 else 65535) and
                    r[5] == checksum(words, expected), 'wrong CRC, return value, tags or RAM pixels')
            packets.append(record | {'words': words, 'bank_fnv32': r[5]})
    prefix = [31, 38, 39, 40, 41, 32, 33, 34, 35, 36, 37, 26, 27, 28, 29, 30, 42, 43, 44, 45, 60, '_mac_policy_initmach',
              61, 62, 64, 65, 66, 67, 68, 69, 72, 88, 92, 89, 93, 90, 94, 91, 95, 96, 100, 97, 101, 98, 102, 99, 104,
              108, 105, 109, 106, 110, 107, arm, '_img4_interface_register']
    if not good:
        tail = ['_panic', '_panic_trap_to_debugger', method.TRAP]+[method.PUT]*len(method.MESSAGE)
        trap = [r for k, r, _ in rows if k == method.TRAP]
        message = bytes(r[0] & 255 for k, r, _ in rows if k == method.PUT)
        caller = method.trace.BASE+method.ORIGIN
        require(path == prefix+tail and notes == [72] and len(trap) == 1 and trap[0][0] == 3 and
                trap[0][2] == method.trace.BASE+method.FORMAT and trap[0][7] == caller and message == method.MESSAGE and
                f'panic(cpu 0 caller {caller:#x}): '+message.decode() in log.splitlines() and not packets,
                'unexpected refusal')
    else:
        suffix = [disarm, SAVE, 111, DRAW, REPORT, 103, 80, 70, 69, 73, '_image4_v2_interface_register',
                  '_amfi_interface_register', 81, 70]
        for n in range(2, 8):
            suffix.extend([69, 72+n, 80+n, 70])
        suffix.extend([71, 63, 54, DRAW, REPORT, 55, 56, 57, 58, '_trust_cache_runtime_init',
                       59, DRAW, REPORT, '_load_static_trust_cache', 46, DRAW, REPORT, STOP])
        require(path == prefix+suffix and notes == [step for n in range(8) for step in (72+n, 80+n)] and
                tuple(p['step'] for p in packets) == STEPS and 'panic(cpu ' not in log and
                log.count('Security policy loaded: Apple Mobile File Integrity (AMFI)') == 1 and
                [s for s in log.splitlines() if 'external trust cache module' in s] ==
                ['attempting to load 3 external trust cache modules', *(f'loaded external trust cache module: {i}'
                  for i in range(3)), 'completed loading external trust cache modules'], 'post-callback path or serial drift')
    return {'path': path[:-len(method.MESSAGE)] if not good else path, 'notes': notes, 'packets': packets,
            'endpoint': 'S046' if good else 'panic', 'formatted': None if good else message.decode()}


def inspect(d, case):
    paths = ('serial.log', 'cpu.log', 'qemu.log', 'run.json')
    require(cal.private(d) and all(not (d/n).is_symlink() and (d/n).is_file() and (d/n).stat().st_size < 12 << 20
                                   for n in paths), 'unsafe recording')
    rec = json.loads((d/'run.json').read_bytes())
    pid = rec.pop('qemu_pid')
    hashes = files(d)
    with tempfile.TemporaryDirectory(dir=WORK) as tmp:
        require(rec == stage(Path(tmp), case) and hashes == files(Path(tmp)) and type(pid) is int and pid > 0,
                'recipe, input or process mismatch')
    log = (d/'serial.log').read_bytes().decode('ascii').replace('\r', '')
    cpu = (d/'cpu.log').read_text()
    require(log.count('UEFI firmware (version ') == log.count('UNIXNU: UniXNU ') ==
            log.count('Darwin Kernel Version 25.5.0:') == log.count('Security policy loaded: AppleImage4 hooks') == 1 and
            re.fullmatch(r'qemu-system-aarch64: terminating on signal 15 from pid [1-9][0-9]* \([^\n]*\)\n',
                         (d/'qemu.log').read_text()), 'serial or host stop drift')
    order = c2.verify(log, cpu, rec['report'], rec['symbols'])
    require([n for n in order if n in c2.boot_steps()] == c2.boot_steps()[:8 if case == 'omitted' else 12] and
            not set(order).intersection(('_OSKextRemoveKextBootstrap', '_PE_lockdown_iokit', '_vfs_mountroot')),
            'wrong startup or late execution')
    result = check_records(records(cpu, rec['symbols']), case, log)
    return result | {'pid': pid, 'efi_normalized': hashes, 'capture': {k: sha(d/k) for k in paths}}


def verify(ledger, *, replay):
    qualify()
    require(ledger.parent == WORK and ledger.name.startswith('ledger-') and cal.private(ledger), 'not private ledger')
    results = {case: inspect(ledger/case, case) for case in CASES}
    a, b = (results[k]['efi_normalized'] for k in CASES)
    require(len({r['pid'] for r in results.values()}) == 2 and a != b and a | {method.TREE: b[method.TREE]} == b,
            'not independent guests or other normalized input changes')
    data = json.dumps(results, indent=2, sort_keys=True)+'\n'
    path = ledger/'verified.json'
    if replay:
        require(not path.is_symlink() and path.read_text() == data, 'replay mismatch')
    else:
        with path.open('x') as f:
            f.write(data)
    print('verified:', sha(path))
    return results


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--build', action='store_true')
    group.add_argument('--capture', action='store_true')
    group.add_argument('--replay', type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    require(os.geteuid() and shutil.disk_usage(ROOT).free > 12 << 30, 'non-root and space required')
    if args.build:
        build()
    else:
        verify(create() if args.capture else args.replay.absolute(), replay=not args.capture)
