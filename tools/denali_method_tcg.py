"""Reproduce the photographed diagnostic by omitting one ADT property in diskless C2 only."""
import argparse
import contextlib
import json
import os
import re
import select
import shutil
import subprocess
import tempfile
import time
import tomllib
from pathlib import Path

import adt
import c2
import denali_ec0_tcg as cal
import denali_ec0_trace as trace
from denali_shadow_stage import encode
from r0 import CORE, require, sha
from sources import ROOT

WORK = ROOT/'build/denali-phase-sim-sucydl7j'
PROFILE = CORE/'profiles/os/macos-27.3-26C5035r/profile.toml'
PROFILE_PIN = 'c2b2b644f6b022190ceba6708e8810d4e11088632ececf8f17a21cd705d0cb21'
KEY = 'crypto-hash-method'
VALUE = b'sha2-384\0'
CASES = ('omitted', 'profile', 'appended')
TREE = 'EFI/UniXNU/Payloads/kernel.macho.adt'
PUT, TRAP = '_consdebug_putc', '_DebuggerTrapWithState'


def tree(blob):
    """Add crypto-hash-method to a field_adt blob. No seed, kernel or trust changes."""
    nodes = adt.decode(blob)
    require(len(blob) == 11544 and encode(nodes) == blob and '/chosen' in nodes and
            all(KEY not in n for n in nodes.values()), 'unexpected field ADT')
    nodes['/chosen'][KEY] = VALUE
    out = encode(nodes)
    require(adt.decode(out) == nodes and len(out) == len(blob)+48 and
            out[10204:10236] == KEY.encode().ljust(32, b'\0') and out[10240:10249] == VALUE and
            out[10308:10340] == b'TrustCache'.ljust(32, b'\0'), 'fixed tree layout')
    return out


def profile():
    require(sha(PROFILE) == PROFILE_PIN, 'wrong OS profile')
    value = tomllib.loads(PROFILE.read_text())['adt']['chosen']['string'][KEY].encode('ascii')+b'\0'
    require(value == VALUE, 'unexpected hash method')
    return value


def project(blob, case):
    require(case in CASES, 'unknown ADT comparison')
    tree = adt.decode(blob)
    require(encode(tree) == blob and tree['/chosen'].get(KEY) == VALUE and
            sum(KEY in props for props in tree.values()) == 1, 'wrong profile input')
    if case != 'profile':
        del tree['/chosen'][KEY]
        if case == 'appended':
            tree['/chosen'][KEY] = VALUE
    out = encode(tree)
    require(adt.decode(out) == tree and len(out) == len(blob)-48*(case == 'omitted'), 'bad ADT layout')
    return out


def stage(d, case):
    profile()
    rec = cal.stage(d, WORK, 'after-nop')
    path = d/'synthetic'/TREE
    path.write_bytes(project(path.read_bytes(), case))
    syms = c2.addresses(WORK/'c2/mach.development.bcm2837', rec['report']['text_delta'],
                        (*trace.POINTS, trace.PHASE, PUT, TRAP))
    require(syms == rec['symbols'] | {k: syms[k] for k in (PUT, TRAP)}, 'wrong checkpoint set')
    args = cal.guest.command(d, rec['report'], syms, {}, False, trace=True)
    args.extend(['-icount', 'shift=3,align=off,sleep=on'])
    args[args.index('stdio')] = 'file:serial.log'
    return {'report': rec['report'], 'symbols': syms, 'argv': list(map(str, args))}


def capture(d, rec):
    syms = rec['symbols']
    bsd = f' PC={syms["_bsd_init"]:016x} '.encode()
    put = f' PC={syms[PUT]:016x} '.encode()
    with (contextlib.closing(select.kqueue()) as kq, (d/'cpu.log').open('xb') as cpu, (d/'qemu.log').open('xb') as log):
        registration = select.kevent(cpu.fileno(), filter=select.KQ_FILTER_VNODE,
                                     flags=select.KQ_EV_ADD | select.KQ_EV_CLEAR, fflags=select.KQ_NOTE_WRITE)
        kq.control([registration], 0)
        with subprocess.Popen(rec['argv'], cwd=d, stdin=subprocess.DEVNULL, stdout=log, stderr=log) as vm:
            try:
                deadline = time.monotonic()+175
                previous, chars = b'', 0
                with (d/'cpu.log').open('rb') as stream:
                    while time.monotonic() < deadline:
                        require(vm.poll() is None and os.fstat(cpu.fileno()).st_size < 12 << 20 and
                                shutil.disk_usage(d).free > 11 << 30, 'guest stopped or trace budget')
                        if not kq.control(None, 1, 3):
                            continue
                        block = previous+stream.read()
                        chars += block.count(put)
                        # The original formatter emitted 40 bytes before reboot in the pilot.
                        if bsd in block or chars >= 40:
                            return vm.pid
                        previous = block[1-len(put):]
                raise TimeoutError('missing panic output or BSD entry')
            finally:
                if vm.poll() is None:
                    vm.terminate()
                try:
                    vm.wait(timeout=6)
                except subprocess.TimeoutExpired:
                    vm.kill()
                    vm.wait()


def create():
    require(os.geteuid() != 0 and shutil.disk_usage(ROOT).free > 12 << 30, 'non-root and space required')
    os.umask(0o077)
    cal.check_build(WORK, phase=True)
    ledger = Path(tempfile.mkdtemp(prefix='ledger-method-', dir=WORK))
    print(ledger, flush=True)
    for case in CASES:
        d = ledger/case
        d.mkdir()
        rec = stage(d, case)
        rec['qemu_pid'] = capture(d, rec)
        (d/'run.json').write_text(json.dumps(rec, indent=2)+'\n')
        print(case, rec['qemu_pid'], flush=True)
    return ledger


def rows(cpu, syms):
    names = {v: k for k, v in syms.items()}
    require(len(names) == len(syms) and set(syms) == set(c2.STAGES).union(trace.POINTS, (trace.PHASE, PUT, TRAP)),
            'wrong PC set')
    names[0x4cb97488] = 'entry'
    result = []
    for block in cpu.split(' PC=')[1:]:
        pc = int(block[:16], 16)
        state = re.findall(r'^PSTATE=([0-9a-f]{16}) .*? (EL\d[th]) ', block, re.MULTILINE)
        regs = re.findall(r'\bX0([0-7])=([0-9a-f]{16})\b', block)
        require(pc in names and (names[pc] == 'entry') == (not result) and len(state) == 1 and
                state[0][1] == ('EL1t' if result else 'EL1h') and ''.join(k for k, _ in regs) == '01234567', 'bad CPU row')
        result.append((names[pc], tuple(int(v, 16) for _, v in regs), int(state[0][0], 16)))
    require(result and len(result) == cpu.count('PC=') == cpu.count('PSTATE='), 'incomplete CPU log')
    return result


MESSAGE = b'panic: non-sensical crypto hash method: '
ORIGIN, FORMAT = 0x25a08d4, 0x4e8489


def refused(records, log, image):
    phase = trace.PHASE
    names = [k for k, _, _ in records]
    start = names.index(phase)
    tail = [phase, phase, '_img4_interface_register', '_panic', '_panic_trap_to_debugger', TRAP,
            trace.SYNC, trace.OBSERVE, trace.COPY, trace.COPIED]+[PUT]*len(MESSAGE)
    prohibited = set(tail).difference((trace.SYNC, trace.OBSERVE)).union(
        (trace.EVENT, trace.TRIAL, '_panic_with_options', '_image4_v2_interface_register', '_amfi_interface_register', '_bsd_init'))
    require(start and names[start-1] == '_OSRuntimeInitializeCPP' and names[start:] == tail and
            not prohibited.intersection(names[:start]),
            'not the original pre-return panic')
    for i, name in enumerate(names[:start]):
        if name == trace.SYNC:
            require(names[i+1] == trace.OBSERVE and records[i][1][:2] == records[i+1][1][:2] and
                    records[i][1][1] >> 26 == 0x25, 'unexpected earlier exception')
        if name == trace.OBSERVE:
            require(i and names[i-1] == trace.SYNC, 'unmatched observer')
    args = [r for _, r, _ in records[start:]]
    require([r[:4] for r in args[:2]] == [(0, 2, 0, 3), (1, 2, 0, 3)] and
            all(s & 0x3df == 0x204 for _, _, s in records[start:start+2]), 'bad phase')
    caller, fmt = trace.BASE+ORIGIN, trace.BASE+FORMAT
    require(args[3][0] == args[4][0] == args[5][2] == fmt and args[5][0] == 3 and args[5][7] == caller,
            'wrong panic, caller or format pointer')
    image.seek(FORMAT)
    require(image.read(3) == b'%s\0', 'format drift')
    pc = args[8][0]-trace.BASE
    image.seek(pc)
    require(args[6][:2] == args[7][:2] and args[6][1] == 0x02000000 and args[8][2] == 4 and
            args[9][:3] == (args[6][0], 0xe7ffdeff, 0) and pc == 0x49715a4 and image.read(4) == bytes.fromhex('ffdeffe7'),
            'not the C2 debugger trap')
    text = bytes(r[0] & 255 for r in args[10:])
    line = f'panic(cpu 0 caller {caller:#x}): '+text.decode('ascii')
    require(text == MESSAGE and log.count('panic(cpu ') == 1 and line in log.splitlines() and
            log.index('Security policy loaded: AppleImage4 hooks') < log.index(line), 'panic characters and serial disagree')
    return {'endpoint': 'panic', 'caller_offset': hex(ORIGIN), 'format_offset': hex(FORMAT), 'trap_offset': hex(pc),
            'db_op': 3, 'formatted': text.decode('ascii'), 'phase_events': [r[:4] for r in args[:2]]}


def inspect(d, case):
    paths = ('run.json', 'serial.log', 'qemu.log', 'cpu.log')
    require(cal.private(d) and all((d/f).is_file() and not (d/f).is_symlink() and (d/f).stat().st_size <= 12 << 20
                                   for f in paths), 'nonprivate or oversized capture')
    rec = json.loads((d/'run.json').read_bytes())
    pid = rec.pop('qemu_pid')
    files = cal.hashes(d, phase=True)
    with tempfile.TemporaryDirectory(dir=WORK) as tmp:
        fresh = Path(tmp)
        require(type(pid) is int and pid > 0 and rec == stage(fresh, case) and cal.hashes(fresh, phase=True) == files,
                'recipe, EFI or argv changed')
    log = (d/'serial.log').read_bytes().decode('ascii').replace('\r', '')
    require(log.count('UEFI firmware (version ') == log.count('UNIXNU: UniXNU ') == log.count(cal.screen.VIDEO) ==
            log.count('Darwin Kernel Version 25.5.0:') == log.count('Security policy loaded: AppleImage4 hooks') == 1 and
            'boot refused:' not in log and 'load_init_program:' not in log and
            re.fullmatch(r'qemu-system-aarch64: terminating on signal 15 from pid [1-9][0-9]* \([^\n]*\)\n',
                         (d/'qemu.log').read_text()), 'firmware, host stop or serial drift')
    cpu = (d/'cpu.log').read_text()
    syms = rec['symbols']
    order = c2.verify(log, cpu, rec['report'], syms)
    steps = c2.boot_steps()
    path = [k for k in order if k in steps]
    require(path == steps[:8 if case == 'omitted' else 16], 'wrong startup sequence')
    records = rows(cpu, syms)
    with (d/cal.guest.PAYLOAD/'kernel.macho').open('rb') as image:
        if case == 'omitted':
            result = refused(records, log, image)
        else:
            require('panic(cpu ' not in log and PUT not in order and TRAP not in order and order[-1] == '_bsd_init',
                    'unexpected panic or stop')
            normal = trace.check_rows('after-nop', [(k, r[:4], s) for k, r, s in records], syms, image, None)
            result = {'endpoint': normal['endpoint'], 'phase_events': normal['phase_events']}
    return result | {'qemu_pid': pid, 'startup': path, 'files_normalized': files,
                     'capture': {k: sha(d/k) for k in paths}}


def compare(results):
    require(set(results) == set(CASES) and len({r['qemu_pid'] for r in results.values()}) == 3 and
            all(type(r['qemu_pid']) is int and r['qemu_pid'] > 0 for r in results.values()), 'missing guest')
    files = results['profile']['files_normalized']
    require(TREE in files and all(TREE in r['files_normalized'] and
            r['files_normalized'] | {TREE: files[TREE]} == files for r in results.values()) and
            len({r['files_normalized'][TREE] for r in results.values()}) == 3, 'other EFI differences or repeated tree')
    for case in CASES:
        positive = case != 'omitted'
        r = results[case]
        require(r['startup'] == c2.boot_steps()[:16 if positive else 8] and
                r['phase_events'] == [[i, 2, 0, 3] for i in range(4 if positive else 2)] and
                r['endpoint'] == ('bsd_init' if positive else 'panic'), 'wrong outcome')
        if not positive:
            require(r['formatted'] == MESSAGE.decode('ascii') and r['db_op'] == 3 and r['caller_offset'] == hex(ORIGIN)
                    and r['format_offset'] == hex(FORMAT) and r['trap_offset'] == '0x49715a4', 'wrong omitted result')


def verify(ledger, *, replay):
    cal.check_build(WORK, phase=True)
    require(ledger.parent == WORK and ledger.name.startswith('ledger-method-') and cal.private(ledger), 'wrong ledger')
    results = {case: inspect(ledger/case, case) for case in CASES}
    data = json.dumps(results, indent=2, sort_keys=True)+'\n'
    compare(json.loads(data))
    path = ledger/'verified.json'
    if replay:
        require(not path.is_symlink() and path.read_text() == data, 'replay changed')
    else:
        with path.open('x') as file:
            file.write(data)
    print('verified:', sha(path))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--capture', action='store_true')
    mode.add_argument('--replay', type=Path)
    options = parser.parse_args()
    os.umask(0o077)
    verify(create() if options.capture else options.replay.absolute(), replay=not options.capture)
