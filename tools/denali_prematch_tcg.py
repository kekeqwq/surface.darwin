"""Diskless validation of an early field trace and the late S137 sibling."""
import contextlib
import json
import os
import re
import select
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import denali_prematch as build
from denali_counts_gop import screen
from denali_hint_tcg import MENU, args
from denali_interval_tcg import c2
from denali_protection_tcg import (
    BOOT,
    KEY,
    LOG,
    MARK,
    PROFILE,
    RETURNS,
    STOP,
    VM,
    cal,
    early,
    early_trace,
    gop,
    layout,
    old,
    pins,
    span,
)
from r0 import require, sha
from sources import ROOT

FIELDS = tuple(ROOT/'build'/('prematch-field-'+k) for k in ('4o05d6sv', '_j6pk1my'))
WINDOWS = tuple(ROOT/'build'/('prematch-window-'+k) for k in ('7icolr81', '3njyzueu'))
FIELD, WINDOW = FIELDS[0], WINDOWS[0]
MAPS = dict(zip((*FIELDS, *WINDOWS), (
    '58f5f030f7311a303048044dd0e8adcb7153560d73848602fd2dfc90f0a7c8cc',
    'f49f40cdf3870f0875ffb87beb2944fc7bdbdcf0525afc2adc6587280ac599f6',
    'ddd7f4901e307394d73e3cb4587828d3157d0245aef0cb5252b9d75231c68b88',
    '2ca918d9f423ab96878ee0d38f90d26383c4ca9715b73d09bd850cce3cd8120a'), strict=True))
IMAGE = '1b07ac5f65ade9f0e9cf1478f463baa6727df565a22fa0948eb66fc61b111959'
WIN_IMAGE = '9b5c5898a917aaa5533a70e11a070bc156e219f3b4851448270ca87fa973ec7f'
NATIVE = ('99bda742bb88f440dea60218423a0cc23f399d0de3ce4c4c3a8d745f17c4b966',
          '5a2507c81378138b44d2fa03acf12acccdfcec5dea035a0245dee41c92a1d5b4')
MEMBERS = ('8ccfee02b11cc68f3c80ef70a698eae4c08757e643a3c8a4496fd48d8c49a2c8',
           '7fc28247877b5d2bc93bd83a1ad1b6b5b3953e3a3ff9aa7aed6748b992d7b8fa')
PE = '_PE_lockdown_iokit'
ZALLOC = '_zalloc_iokit_lockdown'
MATCH = '_StartIOKitMatching'
LIST = '_kernel_list_tests'
POST = '_kernel_do_post'
XLIST = '_xnupost_list_tests'
XRUN = '_xnupost_run_tests'
XCONFIG = '_xnupost_parse_config'
LATE = {'list.return': (BOOT, 0x428, LIST), 'post.return': (BOOT, 0x42c, POST),
        'postlog.return': (BOOT, 0x458, LOG), 'pelog.return': (BOOT, 0x480, LOG),
        's136.return': (BOOT, 0x488, MARK), 'pe.return': (BOOT, 0x48c, PE),
        'zalloc.return': (PE, 0x10, ZALLOC), 's137.return': (PE, 0x18, MARK),
        'run.return': (POST, 0x20, XRUN)}
HALT = (*(k for k in gop.HALT if k != PE), 's137.return', 'pe.return')
PCS = (*pins.PCS[:-1], pins.PCS[-1]+0x10)
LOGS = {FIELD: build.wide.LOGS, WINDOW: old.LOGS}


def symbols(work, keys):
    path = work/PROFILE/'mach.development.map'
    require(work in MAPS and sha(path) == MAPS[work], 'other map')
    text = path.read_text(errors='replace')
    require('_denali_sim_' not in text and '_denali_ec0_trial' not in text and
            ('_denali_window_' in text) == (work in WINDOWS), 'mixed profiles')
    found = {}
    for a, n, k in re.findall(r'^0x([A-F0-9]+)\s+0x([A-F0-9]+)\s+\[ *\d+\] (\S+)$', text, re.MULTILINE):
        if k in keys:
            require(k not in found, 'repeated symbol: '+k)
            found[k] = int(a, 16)-layout.VA, int(n, 16)
    require(set(found) == set(keys), 'missing functions: '+str(set(keys)-set(found)))
    return found


def calls(data, mapped, virt):
    def offset(name):
        return mapped[name][0]+0x4648000

    draw = 0x74 if virt else 0x78
    points = {}
    for key, (owner, after, target) in (RETURNS | LATE | {'draw.return': (MARK, draw, VM)}).items():
        require(4 <= after < mapped[owner][1], 'outside function')
        site = offset(owner)+after
        layout.branch(data, site-4, offset(target))
        if target == MARK:
            require(struct.unpack_from('<I', data, site-8)[0] == 0x52800000 | (int(key[1:].split(".")[0]) << 5),
                    'wrong marker '+key)
        points[key] = site
    layout.branch(data, offset(PE)+0x2c, offset(MATCH), 5)
    layout.branch(data, offset(LIST)+0x14, offset(XLIST), 5)
    require(data[points['post.return']:points['post.return']+4] == bytes.fromhex('e0060035'), 'changed POST branch')
    at = points['draw.return']
    require(data[at-16:at-12] == bytes.fromhex('177438d5') and
            data[at:at+16] == bytes.fromhex('177418d5 df3f03d5 082038d5 1f0116eb'), 'PAR/TTBR0 restore drift')
    if virt:
        layout.branch(data, offset(MARK)+0x9c, offset(STOP))
        require(data[at+16:at+40] == bytes.fromhex('21010054 35421bd5 df3f03d5 7f260271 61010054 20118052') and
                data[at+44:at+76] == bytes.fromhex(
                    '5f2003d5 ffffff17 5f2003d5 ffffff17 7f260271 61000054 5f2003d5 ffffff17'), 'guest stop drift')
    else:
        require(data[at+16:at+68] == bytes.fromhex(
            'e1000054 35421bd5 df3f03d5 7f260271 21010054 5f2003d5 ffffff17 '
            '5f2003d5 ffffff17 7f260271 61000054 5f2003d5 ffffff17'), 'field stop drift')
    return points


def image_info(work):
    image = layout.fileset(work)
    virt = work in WINDOWS
    report = json.loads(image.with_name('verified.json').read_bytes())
    require(work in MAPS and sha(image) == report['sha256'] == (WIN_IMAGE if virt else IMAGE) and
            report['native_sha256'] == sha(work/PROFILE/'mach.development.bcm2837') == NATIVE[virt] and
            sha(image.with_name('kernel.macho.trustcache')) == report['trust_sha256'] == layout.STOCK and
            report['entry'] == '0xfffffff00bb97488' and report['members'] == 80 and report['text_delta'] == 0x4648000 and
            report['bytes'] == 0x8804000 and report['missing'] == report['stubbed'] == report['branches'] == 0,
            'wrong image or link')
    return report


def extra(virt):
    return {*gop.EXTRA, *old.EXTRA, ZALLOC, XLIST, XRUN, XCONFIG, PE, MATCH, BOOT} - (set() if virt else
           {STOP, '_denali_window_report'})


def targets(virt):
    return extra(virt).union(*({owner, target} for owner, _, target in (RETURNS | LATE).values()))


def qualify():
    for pair in (FIELDS, WINDOWS):
        virt = pair == WINDOWS
        expected = build.files(virt)
        for w in pair:
            image_info(w)
            dest = w/PROFILE
            rows = (dest/'link.filelist').read_text().splitlines()
            require(cal.private(w) and all((dest/k).read_text() == v for k, v in expected.items()) and
                    all(json.loads((dest/(k+'.argv.json')).read_bytes()) == build.recipe(virt, k, dest)
                        for k in build.UNITS) and rows == build.changes(virt, dest) and
                    build.members(rows) == MEMBERS[virt], 'wrong inputs or recompiled objects')
            data = layout.fileset(w).read_bytes()
            calls(data, symbols(w, targets(virt)), virt)
            before = layout.fileset(build.PARENTS[virt]).read_bytes()
            require(all(layout.segments(data, pos, count) == layout.segments(before, pos, count)
                        for pos, count in ((0, 12), (0x198000, 2))), 'other sections')
            if not virt:
                end = PCS[-1]-span.VA
                require(data[end:end+12] == bytes.fromhex('9f3f03d55f2003d5ffffff17'), 'other early WFE')


def stage(d, work):
    require(work in LOGS and cal.private(d) and not any(d.iterdir()), 'unknown image or used directory')
    _, files = span.stage(d, gop.sim.OUT, 'ramfb')
    info = image_info(work)
    esp = d/'synthetic/EFI'
    require(sha(esp/KEY) == files[KEY] == span.FILESET and
            (esp/MENU).read_text() == span.c2.CONFIG.format(args=span.ARGS), 'different original guest')
    (esp/KEY).unlink()
    shutil.copyfile(layout.fileset(work), esp/KEY)
    (esp/KEY).chmod(0o400)
    (esp/MENU).unlink()
    with (esp/MENU).open('x') as f:
        f.write(span.c2.CONFIG.format(args=args('default')))
    (esp/MENU).chmod(0o400)
    require(sha(esp/KEY) == info['sha256'] and 'kernPOST' not in args('default') and
            'use_contiguous_hint' not in args('default'), 'non-default POST or hint')
    syms = {}
    if work == FIELD:
        argv = cal.guest.command(d, info, {}, {}, False, trace=False)
        argv.extend(['-D', 'trace.log', '-d', 'exec,nochain', '-dfilter',
                     ','.join(f'{pc:#x}+4' for pc in dict.fromkeys(PCS)), '-qmp', 'unix:qmp.sock,server=on,wait=off'])
    else:
        mapped = symbols(work, targets(True))
        syms = c2.addresses(work/PROFILE/'mach.development.bcm2837', 0x4648000, targets(True))
        require(all(syms[k] == span.VA+0x4648000+mapped[k][0] for k in mapped), 'wrong linked caller')
        points = calls(layout.fileset(work).read_bytes(), mapped, True)
        syms.update({k: span.VA+pos for k, pos in points.items()})
        require(len(set(syms.values())) == len(syms) and span.ENTRY not in syms.values(), 'aliased PC')
        argv = cal.guest.command(d, info, syms, {}, False, trace=True)
        argv.extend(['-icount', 'shift=3,align=off,sleep=on'])
        argv = screen.capture_args(argv)
    argv[argv.index('stdio')] = 'file:serial.log'
    return {'argv': list(map(str, argv)), 'symbols': syms, 'files': files | {KEY: info['sha256'], MENU: sha(esp/MENU)}}


def capture(d, rec):
    path = d/'anon.ram'
    stops = {f' PC={rec["symbols"][k]:016x} '.encode(): k for k in HALT}
    with (contextlib.ExitStack() as cleanup, contextlib.closing(select.kqueue()) as events,
          (d/'cpu.log').open('xb') as cpu, (d/'qemu.log').open('xb') as log, path.open('x+b') as ram):
        cleanup.callback(path.unlink, missing_ok=True)
        os.fchmod(ram.fileno(), 0o600)
        ram.truncate(screen.RAM)
        events.control([select.kevent(cpu.fileno(), filter=select.KQ_FILTER_VNODE, flags=select.KQ_EV_ADD | select.KQ_EV_CLEAR,
                                      fflags=select.KQ_NOTE_WRITE)], 0)
        with subprocess.Popen(rec['argv'], cwd=d, stdin=subprocess.DEVNULL, stdout=log, stderr=log) as guest:
            try:
                deadline = time.monotonic()+150
                with (d/'cpu.log').open('rb') as stream:
                    tail = b''
                    while time.monotonic() < deadline:
                        require(guest.poll() is None and os.fstat(cpu.fileno()).st_size < 12 << 20 and
                                shutil.disk_usage(d).free > 11 << 30, 'guest exited or exceeded budget')
                        if not events.control(None, 1, 3):
                            continue
                        chunk = tail+stream.read()
                        if b' PC=' in chunk and path.exists():
                            st = os.fstat(ram.fileno())
                            require(os.path.samestat(st, path.lstat()) and st.st_nlink == 1 and st.st_size == screen.RAM,
                                    'RAM identity changed')
                            path.unlink()
                        hit = {what for key, what in stops.items() if key in chunk}
                        if hit:
                            require(hit == {STOP} and not path.exists(), 'unexpected terminal: '+str(hit))
                            frame = os.pread(ram.fileno(), 64*3200, screen.FB-screen.BASE+64*3200)
                            require(len(frame) == 64*3200, 'short read')
                            with (d/'banks.bin').open('xb') as f:
                                f.write(frame)
                            return guest.pid
                        tail = chunk[-44:]
                raise TimeoutError('did not observe restored S137 stop')
            finally:
                if guest.poll() is None:
                    guest.terminate()
                try:
                    guest.wait(timeout=6)
                except subprocess.TimeoutExpired:
                    guest.kill()
                    guest.wait()


def first_cpu(d, rec):
    trace = d/'trace.log'
    with (d/'qemu.log').open('xb') as log, subprocess.Popen(rec['argv'], cwd=d, stdin=subprocess.DEVNULL,
                                                             stdout=log, stderr=log) as proc:
        try:
            deadline = time.monotonic()+75
            while proc.poll() is None and time.monotonic() < deadline:
                require(shutil.disk_usage(d).free > 11 << 30 and all(not f.exists() or f.stat().st_size < 1 << 20
                        for f in (trace, d/'serial.log')), 'capture budget')
                if trace.exists() and PCS[-1] in early_trace(trace.read_bytes()):
                    require(early_trace(trace.read_bytes()) == PCS, 'early trace mismatch')
                    early.entry_tcg.capture_frame(d, lambda raw: early.pixels(raw, split=True))
                    return proc.pid
                time.sleep(.15)
            raise TimeoutError('no early VM stop')
        finally:
            if proc.poll() is None:
                proc.terminate()
            try:
                proc.wait(timeout=6)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def create(work):
    require(work in LOGS and os.geteuid() and shutil.disk_usage(work).free > 12 << 30, 'non-root and free space')
    ledger = Path(tempfile.mkdtemp(prefix='ledger-prematch-', dir=work))
    print('ledger:', ledger, flush=True)
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        d = Path(tmp)
        rec = stage(d, work)
        old.check_files(d, rec)
        rec['qemu_pid'] = (first_cpu if work == FIELD else capture)(d, rec)
        old.check_files(d, rec)
        require(not os.path.lexists(d/'anon.ram'), 'temporary RAM retained')
        for name in LOGS[work]:
            (d/name).rename(ledger/name)
    with (ledger/'run.json').open('x') as f:
        json.dump(rec, f, indent=2)
        f.write('\n')
    return ledger


if __name__ == '__main__':
    os.umask(0o077)
    require(len(sys.argv) == 1, 'fixed offline pair')
    qualify()
    for item in (WINDOW, FIELD):
        print(sha(create(item)/'run.json'), flush=True)
