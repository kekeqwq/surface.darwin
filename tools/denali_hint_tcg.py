"""Test the PRELINK transition with only use_contiguous_hint varied. Private, diskless TCG guests."""
import contextlib
import json
import os
import select
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import denali_protection_bundle as bundle
from denali_protection_tcg import WINDOW, gop, layout, old, span, stage
from r0 import require, sha

CASES = ('default', 'zero', 'one')
MENU = 'UniXNU/unixnu.toml'
HELPER = '_arm_vm_page_granular_helper'
COLD = HELPER+'.cold.6'
ARG = 'use_contiguous_hint'
HALT = gop.HALT
STOP = gop.STOP
screen = gop.screen


def args(case):
    require(case in CASES and span.ARGS.count(' '+ARG+'=0') == 1, 'invalid mode or baseline')
    return span.ARGS.replace(' '+ARG+'=0', {'default': '', 'zero': ' '+ARG+'=0', 'one': ' '+ARG+'=1'}[case])


def points():
    mapped = layout.symbols(layout.WINDOWS[0], {HELPER, COLD})
    require((mapped[HELPER][1], mapped[COLD][1]) == (0x378, 16), 'unexpected helper')
    helper, cold = [mapped[k][0]+0x4648000 for k in (HELPER, COLD)]
    with layout.fileset(WINDOW).open('rb') as f:
        f.seek(helper+0x2a8)
        require(f.read(20) == bytes.fromhex('c87a7cf8 a8feffb4 080101ca 68fea7b6 1f000014'), 'different L3 compare')
        f.seek(cold+12)
        require(f.read(4) == bytes.fromhex('80ff37d4'), 'different assertion')
    return {k: span.VA+offset for k, offset in ((HELPER, helper), ('hint.compare', helper+0x2b0),
            ('hint.changed', helper+0x2b8), ('hint.fail', helper+0x334), (COLD, cold))}


def recipe(d, case):
    rec = stage(d, WINDOW)
    require(sha(bundle.WINDOW/'verified.json') == bundle.WINDOW_PIN and
            json.loads((bundle.WINDOW/'run.json').read_bytes()).items() >= rec.items(), 'different prior guest')
    menu = d/'synthetic/EFI'/MENU
    require(menu.read_text() == span.c2.CONFIG.format(args=span.ARGS), 'not the original narrow guest')
    menu.unlink()
    with menu.open('x') as f:
        f.write(span.c2.CONFIG.format(args=args(case)))
    menu.chmod(0o400)
    rec['files'][MENU] = sha(menu)
    argv, syms = rec['argv'], rec['symbols']
    pos = argv.index('-dfilter')+1
    require(argv[pos] == ','.join(f'{v:#x}+4' for v in (span.ENTRY, *syms.values())) and
            argv.count('-no-reboot') == 1 and argv.count('-drive') == 3 and
            'if=none,id=esp,format=raw,readonly=on,file=fat:synthetic' in argv, 'not a fixed diskless run')
    extra = points()
    require(not set(extra).intersection(syms) and len(set(syms.values()) | set(extra.values())) ==
            len(syms)+len(extra), 'duplicate observation')
    argv[pos] += ''.join(f',{x:#x}+4' for x in extra.values())
    syms.update(extra)
    return rec | {'case': case}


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
                            require(not path.exists(), 'RAM not unlinked')
                            frame = os.pread(ram.fileno(), 64*3200, screen.FB-screen.BASE+64*3200)
                            require(len(frame) == 64*3200, 'short read')
                            with (d/'banks.bin').open('xb') as f:
                                f.write(frame)
                            return guest.pid
                        tail = chunk[-44:]
                raise TimeoutError('no monitored terminal PC')
            finally:
                if guest.poll() is None:
                    guest.terminate()
                try:
                    guest.wait(timeout=6)
                except subprocess.TimeoutExpired:
                    guest.kill()
                    guest.wait()


def collect(case):
    require(case in CASES and os.geteuid() and shutil.disk_usage(WINDOW).free > 12 << 30, 'private guest only')
    ledger = Path(tempfile.mkdtemp(prefix='ledger-hint-'+case+'-', dir=WINDOW))
    print('ledger:', ledger.name, flush=True)
    with tempfile.TemporaryDirectory(dir=WINDOW) as folder:
        d = Path(folder)
        rec = recipe(d, case)
        old.check_files(d, rec)
        try:
            rec['qemu_pid'] = capture(d, rec)
        finally:
            for k in ('cpu.log', 'qemu.log', 'banks.bin', 'serial.log'):
                if (d/k).exists():
                    (d/k).rename(ledger/k)
        old.check_files(d, rec)
        require(not os.path.lexists(d/'anon.ram'), 'retained RAM')
    with (ledger/'run.json').open('x') as f:
        json.dump(rec, f, indent=2)
        f.write('\n')
    print(case, sha(ledger/'run.json'), flush=True)
    return ledger


if __name__ == '__main__':
    require(len(sys.argv) == 1, 'fixed cases only')
    os.umask(0o077)
    bundle.tcg.qualify()
    for variant in CASES:
        collect(variant)
