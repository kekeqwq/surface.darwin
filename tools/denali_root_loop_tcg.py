"""Diskless validation of an early field trace and the root work-loop sibling."""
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

import denali_armcpu_gic_tcg as gic
import denali_matching_tcg as matching
import denali_prematch_tcg as parent
import denali_root_loop as build
from denali_counts_gop import screen
from denali_hint_tcg import MENU, args
from denali_interval_tcg import c2
from denali_protection_tcg import (
    KEY,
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
    span,
)
from r0 import require, sha
from sources import ROOT

FIELDS = tuple(ROOT/'build'/('root-loop-field-'+k) for k in ('7d83ynzq', 'umvwij6_'))
WINDOWS = tuple(ROOT/'build'/('root-loop-window-'+k) for k in ('ma8m6u3r', 'oz849cju'))
FIELD, WINDOW = FIELDS[0], WINDOWS[0]
MAPS = dict(zip((*FIELDS, *WINDOWS), (
    'ee446f8839f8ab0cbb7659847137ad86d966453130f5481193e933faf7864054',
    '50aa472c554f6801b96e0da3c8ecddc222887cc99bc138ff45528dfc29439cdd',
    'dcbc8978155aed4748576da495bb18a837b1e1d33417583cc1e4a8f6e7ac0c92',
    '3f5722b097798b1022bbdd2f1c5f750b68ff02fad32c7795619105f9d0956a8d'), strict=True))
IMAGE = '73078546feb748aa591dd3429213f5ff85b723fcafe6de68cc58f5bac8c09162'
WIN_IMAGE = 'c7cecec71abf09b05c732e1eed90b990fc83487d99812fa134700f533663d834'
NATIVE = ('aa8d9554d31550fcd4e7f6616d912c71eedf6dd6f5cab00ce7a37f953472c467',
          '1ad870d0c6fef3390c15735e5041a5d2a808739cd8557d75f09414cce36050ce')
MEMBERS = ('82e6099ed88b44ef7ab058e850b3d641a8d4ea8058f036192178d0574d1140fa',
           'c56c273827dca522356ae9a1de330ba23703b66f14e9f6349e91d462bb3eb466')
PE, MATCH, LIST, XLIST = parent.PE, parent.MATCH, parent.LIST, parent.XLIST
NUB = matching.ROOT_NUB
FACTORY = '__ZN10IOWorkLoop8workLoopEv'
INIT = '__ZN10IOWorkLoop4initEv'
MAIN = '__ZN10IOWorkLoop10threadMainEv'
THREAD = '_kernel_thread_start'
TAG = '_thread_set_tag'
LATE = parent.LATE | {
    'root.return': (MATCH, 0x38, NUB), 's138.return': (NUB, 0x1c, MARK),
    'loop.return': (NUB, 0x20, FACTORY), 'thread.return': (INIT, 0x290, THREAD),
    'tag.return': (INIT, 0xb0, TAG)}
FORBIDDEN = (matching.REGISTER, matching.MATCH, matching.JOB, matching.DO_MATCH, matching.MAP_GIC, matching.DIST,
             matching.WAKE, matching.ENABLE, matching.CONTROLLER, matching.HANDLER, matching.CANDIDATE,
             matching.PROBE, matching.ML, '_ml_install_interrupt_handler')
# Registration is also used during early bootstrap. Preserve the full trace,
# and verify its caller and phase relative to S137 when replaying the ledger.
HALT = (*(k for k in gop.HALT if k not in (PE, MATCH)), 'pe.return', 'root.return', 'terminal.return',
        matching.MAP_GIC, matching.DIST, matching.WAKE, matching.ENABLE, matching.CONTROLLER, matching.HANDLER)
PCS = (0x4cb98488, 0x4cb9a290, 0x4cb9a6c0, *([0xfffffff00bb8b74c]*7), 0xfffffff00c29a17c)
LOGS = {FIELD: parent.LOGS[parent.FIELD], WINDOW: parent.LOGS[parent.WINDOW]}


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
        layout.branch(data, offset(MARK)+0xa0, offset(STOP))
        require(data[at+16:at+44] == bytes.fromhex('41010054 35421bd5 df3f03d5 682e0251 1f050071 88010054 e00313aa'),
                'guest stop selector')
    else:
        require(data[at+16:at+40] == bytes.fromhex('01010054 35421bd5 df3f03d5 682e0251 1f050071 48010054'),
                'field stop selector')
    park = at+(48 if virt else 40)
    require(data[park:park+36] == bytes.fromhex(
        '5f2003d5 ffffff17 5f2003d5 ffffff17 682e0251 1f050071 68000054 5f2003d5 ffffff17'),
        'changed terminal, failed restore or unavailable-display exit')
    # The only calls in the complete 60-byte method are S138, the actual
    # factory and the result marker. No return and no registration call.
    root = offset(NUB)
    layout.branch(data, root+0x30, offset(MARK))
    require(mapped[NUB][1] == 0x3c and data[root:root+24] == bytes.fromhex(
        '7f2303d5 f44fbea9 fd7b01a9 fd430091 f30300aa 40118052') and
        data[root+0x20:root+0x30] == bytes.fromhex('604600f9 1f0000f1 68118052 0005881a') and
        data[root+0x34:root+0x3c] == bytes.fromhex('5f2003d5 ffffff17'), 'root selector or park changed')
    points['terminal.return'] = root+0x34
    factory = offset(FACTORY)
    require(data[factory+0x74:factory+0x7c] == bytes.fromhex('10093fd7 40010037') and
            data[factory+0x98:factory+0xa4] == bytes.fromhex('10093fd7 130080d2 e00313aa'), 'init call or null path')
    points['init.return'] = factory+0x78
    points['factory.null'] = factory+0x9c
    return points


def image_info(work):
    image = layout.fileset(work)
    virt = work in WINDOWS
    report = json.loads(image.with_name('verified.json').read_bytes())
    require(work in MAPS and sha(image) == report['sha256'] == (WIN_IMAGE if virt else IMAGE) and
            report['native_sha256'] == sha(work/PROFILE/'mach.development.bcm2837') == NATIVE[virt] and
            sha(image.with_name('kernel.macho.trustcache')) == report['trust_sha256'] == layout.STOCK and
            report['entry'] == ('0xfffffff00bb97488' if virt else '0xfffffff00bb98488') and report['members'] == 80 and report['text_delta'] == 0x4648000 and
            report['bytes'] == 0x8804000 and report['missing'] == report['stubbed'] == report['branches'] == 0,
            'wrong image or link')
    return report


def targets(virt):
    return parent.targets(virt) | {NUB, INIT, FACTORY, MAIN, TAG, THREAD, *FORBIDDEN}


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
                        for k in (*build.UNITS, "IOPlatformExpert")) and rows == build.changes(virt, dest) and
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
        argv.extend(a for event in gic.EVENTS for a in ('-trace', 'enable='+event))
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
                                shutil.disk_usage(d).free > 9 << 30, 'guest exited or exceeded budget')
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
                raise TimeoutError('did not observe restored root work-loop stop')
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
                require(shutil.disk_usage(d).free > 9 << 30 and all(not f.exists() or f.stat().st_size < 1 << 20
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
    require(work in LOGS and os.geteuid() and shutil.disk_usage(work).free > (10 << 30)+(640 << 20), 'non-root and free space')
    ledger = Path(tempfile.mkdtemp(prefix='ledger-root-loop-', dir=work))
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
