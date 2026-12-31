"""Diskless S049 positive and unchanged missing-property panic control. Never a board image."""
import argparse
import hashlib
import json
import os
import re
import shutil
import tempfile
from pathlib import Path

import denali_counts as counts
from denali_return_tcg import (
    CASES,
    DRAW,
    MARK,
    NOTE,
    POINTS,
    REPORT,
    SAVE,
    STOP,
    c2,
    cal,
    method,
    virt_console,
)
from r0 import require, sha
from sources import ROOT

sim = counts.sim
WORK = ROOT/'build/counts-sim-ddch1qds'
FIELD = ROOT/'build/counts-field-jx7_2gup'
IMAGE = '5ba04d31b3d8f12ca9dbbca2bd2fecb794b6ddaac9c659bedb7b3965ab032344'
FIELD_IMAGE = '6c97d51865940b6779cfcb60e75b204594ff7ce6b7580d7ce4e27944f582d8e6'
OBSERVER = 'cc63eaf70b1a06e8303079c981a8c76865769695a6978d411b22d2c8b63d79ae'
PREVIOUS = counts.live.field.bundle.LEDGER/'verified.json'
REMOVE = '_OSKextRemoveKextBootstrap'
LOCK = '_machine_lockdown'
LATE = {'_PE_lockdown_iokit', '_StartIOKitMatching', '__ZN6ArmCpu5startEP9IOService', '_bsd_init', '_vfs_mountroot'}


def qualify():
    require(cal.private(WORK) and cal.private(FIELD) and sha(PREVIOUS) == counts.live.field.bundle.SIM_PIN and
            sha(WORK/'c2-fileset/kernel.macho') == IMAGE != FIELD_IMAGE and
            sha(FIELD/(counts.PROFILE+'-fileset/kernel.macho')) == FIELD_IMAGE and
            sha(WORK/'c2/mach.development.bcm2837') == 'b629e9148985a83f8d16f83f2aacb705bbc2f7628975070049af1da4fd95fb86' and
            sha(WORK/'c2/startup.c') == '8e006644b875955458ab50b488ecb511d6d8a4dbd61f157fddd19ddfb9fbeeb8' and
            sha(WORK/'c2/denali_return_sim.inc') == '20cfdaaaa72df5a56881d7a2b18c903bacde3a1bef66be9b3c9df7f358d657d0',
            'wrong C2 or field sibling')
    for base, dest in ((counts.SIM, WORK/'c2'), (counts.BASE, FIELD/counts.PROFILE)):
        require(sha(dest/'return.o') == OBSERVER and
                sha(dest/'denali_counts.h') == sha(ROOT/'probe/denali_counts.h') ==
                'da2e4b682f1fcdc4f1795d9365dec7cde54b5202e48b227e4568ff7a05f88d40' and
                (dest/'denali_return.inc').read_text() == counts.observer((counts.BASE/'denali_return.inc').read_text()) and
                (dest/'startup.c').read_text() == counts.startup((base/'startup.c').read_text()), 'changed observer')
        members = (dest/'link.filelist').read_text().splitlines()
        tc, = [Path(s) for s in members if s.endswith('/kern_trustcache.o')]
        require(sha(tc) == counts.live.TRUST_OBJECT and all(members.count(str(dest/p)) == 1
                for p in ('return.o', 'startup.o')), 'different counter owner or observer')
    method.profile()
    return json.loads(PREVIOUS.read_bytes())


def files(d, baseline):
    root = d/'synthetic'
    require(not root.is_symlink() and not any(p.is_symlink() for p in root.rglob('*')), 'linked EFI files')
    fileset = {str(p.relative_to(root)): sha(p) for p in root.rglob('*') if p.is_file()}
    adt = (root/method.TREE).read_bytes()
    fileset[method.TREE] = hashlib.sha256(cal.guest.normalized_adt(adt)).hexdigest()
    require(fileset == baseline['efi_normalized'] | {method.TREE[:-4]: IMAGE}, 'other EFI or tree change')
    return fileset


def stage(d, case, baseline):
    require(case in CASES, 'not a fixed case')
    report = c2.stage(d, WORK, True)
    require(report['profile'] == 'c2' and report['sha256'] == IMAGE and report['trust_sha256'] == cal.guest.STOCK and
            report['args'] == c2.ARGS and report['adt_keys'] == ['TrustCache'] and report['members'] == 80 and
            report['branches'] == report['missing'] == report['stubbed'] == 0 and report['bytes'] == 0x8804000 and
            report['entry'] == '0xfffffff00bb97488', 'not stock-trust C2')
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
    files(d, baseline)
    return {'report': report, 'symbols': symbols, 'argv': list(map(str, args))}


def create():
    before = qualify()
    ledger = Path(tempfile.mkdtemp(prefix='ledger-', dir=WORK))
    print('ledger:', ledger, flush=True)
    for case in CASES:
        d = ledger/case
        d.mkdir()
        rec = stage(d, case, before[case])
        rec['qemu_pid'] = sim.capture(d, rec)
        with (d/'run.json').open('x') as out:
            json.dump(rec, out, indent=2)
            out.write('\n')
        print(case, rec['qemu_pid'], flush=True)
    return ledger


def check_path(rows, log, baseline):
    watch = set(POINTS).union(c2.boot_steps()[7:], (REMOVE, '_panic', '_panic_with_options', '_panic_trap_to_debugger'))
    path, packets, notes = [], [], []
    for i, (name, regs, psr) in enumerate(rows):
        if name == NOTE:
            require(i > 0 and rows[i-1][0] == MARK and rows[i-1][1][0] == regs[0] and psr == 0x3c4, 'load note')
            notes.append(regs[0])
        elif name in watch:
            path.append(regs[0] if name == MARK else name)
        if name == '_denali_dispatch_disarm':
            require(regs[0] == 0 and psr == 0x204, 'AppleImage4 did not return zero')
        elif name == SAVE:
            require(regs[:2] == [0, 11] and psr == 0x204, 'wrong return observation')
        elif name == STOP:
            require(regs[0] == 49 and psr == 0x204 and i == len(rows)-1, 'not the restored terminal point')
        elif name == REPORT:
            step, words = regs[0], regs[1:4]
            draw, args, saved = rows[i-1]
            require(i >= 2 and rows[i-2][0] == MARK and rows[i-2][1][0] == step and draw == DRAW and
                    args[1:3] == [step, regs[4]] and psr == saved == 0x3c4 and regs[5] == sim.checksum(words, regs[4]),
                    'wrong RAM bank or render inputs')
            if step in (111, 54, 59):
                rec = sim.packet(*words)
            else:
                rec = counts.packet(*words)
                require(rec['init'] and rec['loaded'] and (rec['static'], rec['engineering']) == (2, 1),
                        'incomplete or changed modules')
            require(rec['step'] == step and rec['phase_on_return'] == 11 and rec['result_u32'] == 0 and
                    rec['phase'] == regs[4] == (11 if step == 111 else 15), 'stage, result or tags drift')
            packets.append(rec | {'words': words, 'bank_fnv32': regs[5]})
    expected = baseline['path'][:-1]+[47, DRAW, REPORT, REMOVE, 48, DRAW, REPORT, LOCK, 49, DRAW, REPORT, STOP]
    require(path == expected and notes == baseline['notes'] and packets[:3] == baseline['packets'][:3] and
            [p['step'] for p in packets] == [111, 54, 59, 46, 47, 48, 49] and 'panic(cpu ' not in log and
            log.count('Security policy loaded: Apple Mobile File Integrity (AMFI)') == 1 and
            [s for s in log.splitlines() if 'external trust cache module' in s] ==
            ['attempting to load 3 external trust cache modules', *(f'loaded external trust cache module: {i}'
              for i in range(3)), 'completed loading external trust cache modules'], 'TCG startup path or serial')
    return {'path': path, 'notes': notes, 'packets': packets, 'endpoint': 'S049', 'formatted': None}


def inspect(d, case, baseline):
    paths = ('run.json', 'serial.log', 'cpu.log', 'qemu.log')
    require(cal.private(d) and all(not (d/k).is_symlink() and (d/k).is_file() and (d/k).stat().st_size < 12 << 20
                                    for k in paths), 'unsafe capture')
    rec = json.loads((d/'run.json').read_bytes())
    pid = rec.pop('qemu_pid')
    with tempfile.TemporaryDirectory(dir=WORK) as tmp:
        require(stage(Path(tmp), case, baseline) == rec and type(pid) is int and pid > 0, 'command mismatch')
    log = (d/'serial.log').read_bytes().decode('ascii').replace('\r', '')
    cpu = (d/'cpu.log').read_text()
    require(log.count('UEFI firmware (version ') == log.count('UNIXNU: UniXNU ') ==
            log.count('Darwin Kernel Version 25.5.0:') == log.count('Security policy loaded: AppleImage4 hooks') == 1 and
            re.fullmatch(r'qemu-system-aarch64: terminating on signal 15 from pid [1-9][0-9]* \([^\n]*\)\n',
                         (d/'qemu.log').read_text()), 'serial or host stop drift')
    order = c2.verify(log, cpu, rec['report'], rec['symbols'])
    require([n for n in order if n in c2.boot_steps()] == c2.boot_steps()[:8 if case == 'omitted' else 13] and
            (REMOVE in order) == (case == 'appended') and not LATE.intersection(order), 'unexpected matching or root')
    rows = sim.records(cpu, rec['symbols'])
    if case == 'omitted':
        result = sim.check_records(rows, case, log)
        require(result['path'] == baseline['path'], 'previous panic changed')
    else:
        result = check_path(rows, log, baseline)
    return result | {'pid': pid, 'efi_normalized': files(d, baseline), 'capture': {k: sha(d/k) for k in paths}}


def verify(ledger, *, replay):
    before = qualify()
    require(ledger.parent == WORK and ledger.name.startswith('ledger-') and cal.private(ledger), 'invalid ledger')
    results = {case: inspect(ledger/case, case, before[case]) for case in CASES}
    a, b = (results[k]['efi_normalized'] for k in CASES)
    require(len({r['pid'] for r in results.values()}) == 2 and a != b and a | {method.TREE: b[method.TREE]} == b,
            'not separate guests or other normalized input changes')
    path = ledger/'verified.json'
    raw = json.dumps(results, sort_keys=True, indent=2)+'\n'
    if replay:
        require(not path.is_symlink() and path.read_text() == raw, 'replay mismatch')
    else:
        with path.open('x') as out:
            out.write(raw)
    print('verified:', sha(path))
    return results


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--capture', action='store_true')
    mode.add_argument('--replay', type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    require(os.geteuid() and shutil.disk_usage(ROOT).free > 12 << 30, 'non-root and free space')
    verify(create() if args.capture else args.replay.absolute(), replay=not args.capture)
