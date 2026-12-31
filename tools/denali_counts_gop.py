"""Diskless narrow-window sibling: real 800x600 GOP and AT results before/after machine_lockdown."""
import argparse
import contextlib
import json
import os
import re
import select
import shutil
import struct
import subprocess
import tempfile
import time
from pathlib import Path

import denali_counts_window as window
import span_image as span
import virt_darwin_screen as screen
from denali_counts_tcg import LATE, LOCK, MARK, REMOVE, c2, cal, sim
from denali_method_live import font
from r0 import require, sha
from sources import ROOT

WORK = ROOT/'build/counts-window-_grndq4v'
PAIR = WORK.with_name('counts-window-uwxksnz3')
IMAGE = '9e34fe2985bf5e238657fb445fb0cf877ad861b071fe0de955ccaf294018a52f'
KERNEL = '19b9853a4fc6f088e13158fae267b1bec9c135ffb09ddeb6920962067e3a5278'
INCLUDE = '6602129d308ab2dff021bddc403df18db4f845193cc29d644a14c890b06f2ebc'
REPORT = '_denali_window_report'
STOP = '_denali_window_stop'
VM = '_denali_vm_mark'
FINALIZE = '_arm_vm_prot_finalize'
EXTRA = (MARK, VM, REPORT, STOP, FINALIZE, '_denali_return_save', '_denali_status_draw')
HALT = ('_panic', '_panic_with_options', '_panic_trap_to_debugger', *sorted(LATE), STOP)


def qualify():
    baseline = window.members()
    require(sha(ROOT/'probe/denali_counts_window.inc') == INCLUDE, 'window observer drift')
    for work in (WORK, PAIR):
        dest = work/window.PROFILE
        out = work/(window.PROFILE+'-fileset')
        require(cal.private(work) and sha(out/'kernel.macho') == IMAGE and sha(out/'kernel.macho.trustcache') == span.CACHE
                and sha(dest/'mach.development.bcm2837') == KERNEL and sha(dest/'denali_counts_window.inc') == INCLUDE and
                sha(dest/'startup.o') == '3314886eae8c7d63343101483ae02582205c159ab2f9290a83faad63561f332f' and
                sha(dest/'arm_init.o') == 'c94787818360c391e620baa2914f4eff4e7436c5451fb94eec3a7db6df2bd2d9', 'other build')
        rows = baseline.copy()
        for name in ('startup', 'arm_init'):
            require((dest/(name+'.c')).read_text() == window.source(name), 'wrong observer source')
            rows[rows.index(str(window.FIELD/(name+'.o')))] = str(dest/(name+'.o'))
        require((dest/'link.filelist').read_text().splitlines() == rows, 'changed start, VM or lockdown object')


def stage(d):
    _, files = span.stage(d, sim.OUT, 'ramfb')
    src = WORK/(window.PROFILE+'-fileset')
    report = json.loads((src/'verified.json').read_bytes())
    require(report['sha256'] == IMAGE and report['trust_sha256'] == span.CACHE and report['text_delta'] == 0x4648000 and
            report['entry'] == '0xfffffff00bb97488' and report['bytes'] == 0x8804000 and
            report['native_sha256'] == KERNEL and report['missing'] == report['stubbed'] == report['branches'] == 0,
            'other kernel layout')
    k = 'UniXNU/Payloads/kernel.macho'
    p = d/'synthetic/EFI'/k
    require(sha(p) == files[k] == span.FILESET, 'unexpected original')
    p.unlink()
    shutil.copyfile(src/'kernel.macho', p)
    p.chmod(0o400)
    require(sha(p) == IMAGE, 'guest kernel drift')
    syms = c2.addresses(WORK/window.PROFILE/'mach.development.bcm2837', report['text_delta'], EXTRA)
    args = cal.guest.command(d, report, syms, {}, False, trace=True)
    args.extend(['-icount', 'shift=3,align=off,sleep=on'])
    args[args.index('stdio')] = 'file:serial.log'
    return {'argv': list(map(str, screen.capture_args(args))), 'symbols': syms, 'files': files | {k: IMAGE}}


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
                raise TimeoutError('did not observe restored S049 stop')
            finally:
                if guest.poll() is None:
                    guest.terminate()
                try:
                    guest.wait(timeout=6)
                except subprocess.TimeoutExpired:
                    guest.kill()
                    guest.wait()


def create():
    qualify()
    d = Path(tempfile.mkdtemp(prefix='ledger-', dir=WORK))
    print('ledger:', d, flush=True)
    rec = stage(d)
    rec['qemu_pid'] = capture(d, rec)
    with (d/'run.json').open('x') as f:
        json.dump(rec, f, indent=2)
        f.write('\n')
    return d


def pixels(raw):
    require(len(raw) == 64*3200, 'wrong window size')
    glyphs = {value: bits for bits, value in font().items()}
    for y in range(32):
        for i, ch in enumerate('S049'):
            bits = glyphs[ch][(y-2)//4] if 2 <= y < 30 else 0
            expect = tuple(0xffffffff if x < 20 and bits & (16 >> (x//4)) else 0xff000000 for x in range(24))
            require(struct.unpack_from('<24I', raw, y*3200+96*i) == expect, 'wrong S049 glyph')
        # S046..S049 in the lower bank. Other pixels can contain boot console output.
        start = (y+32)*3200+4*(128+4*64)
        require(raw[start:start+1024] == (b'\xff'*128+bytes(128))*4, 'missing lower milestones')
    return 32*(96+4*64)


def records(cpu, syms):
    reverse = {addr: name for name, addr in syms.items()}
    require(len(reverse) == len(syms) and set(syms) == set(c2.STAGES).union(EXTRA), 'missing PC filters')
    reverse[span.ENTRY] = 'entry'
    rows = []
    for block in cpu.split(' PC=')[1:]:
        name = reverse.get(int(block[:16], 16))
        regs = re.findall(r'\bX0([0-3])=([a-f0-9]{16})\b', block)
        states = re.findall(r'^PSTATE=([a-f0-9]{16}) .*? (EL\d[th]) ', block, re.MULTILINE)
        require(name and (name == 'entry') == (not rows) and ''.join(k for k, _ in regs) == '0123' and
                len(states) == 1 and states[0][1] == ('EL1t' if rows else 'EL1h'), 'unexpected CPU trace')
        rows.append((name, [int(v, 16) for _, v in regs], int(states[0][0], 16) & 0x3df))
    require(rows and len(rows) == cpu.count('PC=') == cpu.count('PSTATE='), 'partial CPU dump')
    return rows


def check_rows(rows, marks):
    draw = '_denali_status_draw'
    selected = [n for n, _, _ in rows]
    cpp = '_OSRuntimeInitializeCPP'
    expected = ['entry', '_arm_init', '_PE_init_platform', '_ml_unsafe_kernel_text_init', '_arm_vm_init',
                '_pmap_bootstrap', '_PE_init_platform', '_machine_startup', '_kernel_bootstrap', '_bsd_exec_setup',
                '_kernel_bootstrap_thread', '_source_corecrypto14_bootstrap', '_PE_init_iokit', '_InitIOKit', cpp,
                '_iokit_post_constructor_init', cpp, cpp, '_source_corecrypto14_start_once', cpp, cpp, cpp,
                '_img4_interface_register', '_denali_return_save', cpp, cpp, '_image4_v2_interface_register',
                cpp, '_amfi_interface_register', *([cpp]*6), '_trust_cache_runtime_init', '_load_static_trust_cache',
                REPORT, draw, REPORT, draw, REMOVE, REPORT, draw, LOCK, FINALIZE, REPORT, draw, STOP]
    require([k for k in selected if k not in (VM, MARK)] == expected and len(rows) == 250 and
            selected.count(REPORT) == selected.count(draw) == 4 and rows[-1][0] == STOP and
            rows[-1][1][0] == 49 and rows[-1][2] == 0x204, 'wrong startup, late execution or halt')
    args = 0xfffffff007dd93a0
    require(all(r[0] == args and mode == 0x3c4 for k, r, mode in rows if k == VM) and
            [r[0] for k, r, _ in rows if k == MARK] == marks and
            [r[1] for k, r, _ in rows if k == VM] == [*range(8), 9, *marks] and
            [(r[:2], p) for k, r, p in rows if k == '_denali_return_save'] == [([0, 11], 0x204)], 'mark sequence')
    tail = rows[selected.index('_load_static_trust_cache')+1:]
    order, queries = [], []
    for step in range(46, 50):
        if step == 48:
            order.append(REMOVE)
        if step == 49:
            order.extend((LOCK, FINALIZE))
        order.extend((MARK, VM, REPORT, draw))
        mark, call, report, painted = tail[len(order)-4:len(order)]
        require(mark[1][0] == step and mark[2] == 0x204 and call[1][:2] == [args, step] and
                call[2] == report[2] == painted[2] == 0x3c4 and painted[1][:2] == [800, step] and
                report[1] == [step, 7, 0 if step == 49 else 7, 50], 'wrong mapping or late draw')
        queries.append(report[1])
    require([n for n, _, _ in tail] == order+[STOP] and tail[-6][1][0] == args, 'late path or boot args drift')
    return queries


def verify(d, *, replay):
    qualify()
    require(d.parent == WORK and d.name.startswith('ledger-') and cal.private(d) and not os.path.lexists(d/'anon.ram'),
            'not a private window ledger')
    files = ('serial.log', 'cpu.log', 'qemu.log', 'banks.bin', 'run.json')
    require(all(not (d/f).is_symlink() and (d/f).is_file() and (d/f).stat().st_size < 12 << 20 for f in files),
            'unexpected logs')
    rec = json.loads((d/'run.json').read_bytes())
    pid = rec.pop('qemu_pid')
    with tempfile.TemporaryDirectory(dir=WORK) as tmp:
        require(type(pid) is int and pid > 0 and stage(Path(tmp)) == rec, 'unexpected VM recipe')
    esp = d/'synthetic/EFI'
    require(esp.resolve(strict=True) == esp and set(esp.parent.rglob('*')) == {esp, esp/'BOOT', esp/'UniXNU',
            esp/'UniXNU/Payloads', *(esp/name for name in rec['files'])}, 'EFI tree drift')
    for name, digest in rec['files'].items():
        p = esp/name
        st = p.lstat()
        require(p.resolve(strict=True) == p and p.is_file() and st.st_mode & 0o7777 == 0o400 and st.st_nlink == 1 and
                st.st_uid == os.getuid() and (span.digest(span.adt.normalized_adt(span.lease.checked(p, 16384)))
                if name.endswith('.adt') else sha(p)) == digest, 'wrong staged input')
    log = (d/'serial.log').read_bytes().decode('ascii').replace('\r', '')
    require(all(log.count(item) == 1 for item in ('UNIXNU: menu: timeout, booting default 0',
            'DARWINBOOT: ARM64 va=0xFFFFFFF007004000 pa=0x48004000 args=0x50808000 entry=0x4CB97488 owned=0x36000000',
            'window head=0xA878000', screen.VIDEO, 'DARWINBOOT: command line: '+span.ARGS+'\n',
            'inputs validated; exiting boot services', 'hand-off to the kernel')) and
            re.fullmatch(r'qemu-system-aarch64: terminating on signal 15 from pid [1-9][0-9]* \([^\n]*\)\n',
                         (d/'qemu.log').read_text()), 'serial or host stop drift')
    rows = records((d/'cpu.log').read_text(), rec['symbols'])
    prior = window.tcg.WORK/'ledger-xmoa9plt/verified.json'
    require(sha(prior) == 'bdd2453b9cee14d6ba5609dfabed17b3d807b1d776be518b5ed6699fbb5faa1f', 'C2 control drift')
    marks = [v for v in json.loads(prior.read_bytes())['appended']['path'] if type(v) is int]
    result = {'qemu_pid': pid, 'image': IMAGE, 'files_normalized': rec['files'], 'filtered_records': len(rows),
              'queries': check_rows(rows, marks), 'verified_pixels': pixels((d/'banks.bin').read_bytes()),
              'capture': {f: sha(d/f) for f in files}}
    out = d/'verified.json'
    data = json.dumps(result, indent=2, sort_keys=True)+'\n'
    if replay:
        require(not out.is_symlink() and out.read_text() == data, 'GOP replay mismatch')
    else:
        with out.open('x') as f:
            f.write(data)
    print('verified:', sha(out))
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--capture', action='store_true')
    mode.add_argument('--replay', type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    require(os.geteuid() and shutil.disk_usage(ROOT).free > 12 << 30, 'non-root and space required')
    verify(create() if args.capture else args.replay.absolute(), replay=not args.capture)
