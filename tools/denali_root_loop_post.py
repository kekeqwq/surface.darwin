"""Second diskless trace: observe the disabled POST paths and first terminal WFE before ending capture."""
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

import denali_root_loop_tcg as base
from denali_prematch_tcg import XLIST, XRUN
from denali_root_loop_tcg import MARK, WINDOW, layout, old, screen, span
from r0 import require, sha

BASELINE = WINDOW/'ledger-root-loop-q8gadfga'
PIN = '66c3c93c32aa6bc4e6b883219a20af400b3f8934912c8e060bb0065a230c998f'
STOP = 'park.wfe'
EXTRA = {'list.disabled': (XLIST, 0xa4, 'a0008052'), 'list.enabled': (XLIST, 0xac, 'd40a0034'),
         'run.disabled': (XRUN, 0x34, '00bffdb0'), 'run.logged': (XRUN, 0x40, '74000014'),
         'run.enabled': (XRUN, 0x44, 'f40301aa'), 'run.call': (XRUN, 0xa8, '11093fd7'),
         STOP: (MARK, 0xa4, '5f2003d5'), 'restore.failed': (MARK, 0xac, '5f2003d5'),
         'refused.wfe': (MARK, 0xc0, '5f2003d5')}
FORBID = ('list.enabled', 'run.enabled', 'run.call', 'restore.failed', 'refused.wfe')
HALT = (*(k for k in base.HALT if k != base.STOP), *FORBID, STOP)


def stage(d):
    rec = base.stage(d, WINDOW)
    require(sha(BASELINE/'run.json') == PIN and rec.items() <= json.loads((BASELINE/'run.json').read_bytes()).items(),
            'different first trace')
    mapped = base.symbols(WINDOW, {XLIST, XRUN, MARK})
    data = layout.fileset(WINDOW).read_bytes()
    syms, argv = rec['symbols'], rec['argv']
    pos = argv.index('-dfilter')+1
    require(argv[pos] == ','.join(f'{p:#x}+4' for p in (span.ENTRY, *syms.values())), 'other filter')
    for key, (name, off, expected) in EXTRA.items():
        start, length = mapped[name]
        address = syms[name]+off
        pc = address-span.VA
        require(address not in syms.values() and key not in syms and off+4 <= length and
                pc == start+off+0x4648000 and data[pc:pc+4] == bytes.fromhex(expected), 'different target '+key)
        syms[key] = address
        argv[pos] += f',{address:#x}+4'
    require(data[syms[XRUN]-span.VA+0x2c:syms[XRUN]-span.VA+0x34] == bytes.fromhex('08217a39 a8000037') and
            data[syms[XLIST]-span.VA+0xa0:syms[XLIST]-span.VA+0xa4] == bytes.fromhex('68000034'),
            'unexpected test predicates')
    return rec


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
                raise TimeoutError('did not observe S140 WFE')
            finally:
                if guest.poll() is None:
                    guest.terminate()
                try:
                    guest.wait(timeout=6)
                except subprocess.TimeoutExpired:
                    guest.kill()
                    guest.wait()


def create(work):
    require(work == WINDOW and os.geteuid() and shutil.disk_usage(work).free > (10 << 30)+(640 << 20), 'non-root and free space')
    ledger = Path(tempfile.mkdtemp(prefix='ledger-post-', dir=work))
    print('ledger:', ledger, flush=True)
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        d = Path(tmp)
        rec = stage(d)
        old.check_files(d, rec)
        rec['qemu_pid'] = capture(d, rec)
        old.check_files(d, rec)
        require(not os.path.lexists(d/'anon.ram'), 'temporary RAM retained')
        for name in base.LOGS[work]:
            (d/name).rename(ledger/name)
    with (ledger/'run.json').open('x') as f:
        json.dump(rec, f, indent=2)
        f.write('\n')
    return ledger


if __name__ == '__main__':
    os.umask(0o077)
    require(len(sys.argv) == 1, 'fixed sibling only')
    base.qualify()
    print(sha(create(WINDOW)/'run.json'))
