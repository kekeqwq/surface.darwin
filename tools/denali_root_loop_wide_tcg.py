"""Observe the root work-loop stages at logical width 2880 inside a diskless 800x600 virt framebuffer."""
import contextlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import denali_interval_console as console
import denali_interval_stream as stream
import denali_root_loop_tcg as t
import denali_root_loop_wide as wide
from denali_counts_gop import screen
from denali_interval_tcg import DRAW, c2
from denali_root_loop_tcg import (
    HALT,
    KEY,
    MENU,
    PROFILE,
    STOP,
    VM,
    cal,
    layout,
    old,
    span,
)
from r0 import require, sha
from sources import ROOT

TWINS = tuple(ROOT/'build'/('root-loop-wide-'+n) for n in ('l8zg30o2', 'debi1n1g'))
WORK = TWINS[0]
MAPS = dict(zip(TWINS, ('ccef56c5721fca44197f22b5c8702de60231ecc6516e2d7d53ccf7ad88cd428b',
                       '40617c5acd6e4ca10e521b9902bde7ad62f9642575898fbeb50e0b0bce9e2431'), strict=True))
IMAGE = 'fab4f6a4eb4403dae957d4a9993203e4519c1d34efca2e13e8a601fc2f910137'
NATIVE = '065d5f3ed9cedb4f509fd9f66d6d92e01a5d81f6c5fa939a2e3469a077c4d20e'
REPORT = '63d47a402c349ec82469905e994b0c841a88cf1cec471bbe1d3ddafcd8685f25'
MEMBERS = '52ecff2ef892e1ee73d3845337c01ab401edee05f16fb1f244501849d474f83a'
RGB, READ, WIRE = '_denali_wide_rgb', '_denali_wide_readback', '_denali_return_draw'
EXTRA = {RGB, READ, WIRE}
MODES = ('graphics', 'text')
LOGS = t.LOGS[t.WINDOW]


INIT_CALLS = {0x5295ff8: console.CREATE, 0x51ef7ec: console.INIT, 0x51ef7c8: console.INIT, 0x5264c50: console.INIT}
PAINTERS = tuple(pc+8 for pc in console.PAINTERS)


def sites(work, *, trace_console=False):
    path = work/PROFILE/'mach.development.map'
    image = layout.fileset(work)
    require(work in TWINS and sha(path) == MAPS[work] and sha(image) == IMAGE, 'wrong wide window')
    keys = t.targets(True) | EXTRA | {'__start', '_start_first_cpu'}
    if trace_console:
        keys.update(console.CONSOLE)
    syms = c2.addresses(work/PROFILE/'mach.development.bcm2837', 0x4648000, keys)
    mapped = {}
    for a, n, key in re.findall(r'^0x([A-F0-9]+)\s+0x([A-F0-9]+)\s+\[ *\d+\] (\S+)$',
                                path.read_text(errors='replace'), re.MULTILINE):
        if key in keys:
            require(key not in mapped, 'repeated symbol')
            mapped[key] = int(a, 16)-layout.VA, int(n, 16)
    require(set(mapped) == keys and all(a+0x4648000+span.VA == syms[k] for k, (a, _) in mapped.items()) and
            syms['__start'] == wide.ENTRY and wide.PHYSICAL == span.PA+wide.ENTRY-span.VA == 0x4cb98488,
            'map or physical entry')
    data = image.read_bytes()
    layout.branch(data, wide.ENTRY-span.VA, mapped['_start_first_cpu'][0]+0x4648000, 5)
    for owner, off, target in ((VM, 0x3a4, DRAW), (VM, 0x518, WIRE), (VM, 0x52c, READ), (READ, 0x98, RGB)):
        require(off < mapped[owner][1], 'not inside observer')
        layout.branch(data, syms[owner]-span.VA+off, syms[target]-span.VA)
    if trace_console:
        for site, key in (INIT_CALLS | dict.fromkeys(PAINTERS, console.PAINT)).items():
            layout.branch(data, site-4, syms[key]-span.VA)
    syms.update({k: span.VA+v for k, v in t.calls(data, mapped, True).items()})
    require(len(set(syms.values())) == len(syms) and not {span.ENTRY, wide.PHYSICAL}.intersection(syms.values()),
            'PC collision')
    return syms


def qualify():
    require(screen.FB < wide.START == screen.FB+wide.SIZE and wide.SIZE == 2880*64*4 and
            wide.START+wide.SIZE <= screen.FB+screen.SIZE, 'outside virt ramfb')
    files = wide.sources()
    prior = None
    for work in TWINS:
        dest = work/PROFILE
        image = layout.fileset(work)
        rows = (dest/'link.filelist').read_text().splitlines()
        require(cal.private(work) and sha(image.with_name('verified.json')) == REPORT and
                sha(image.with_name('kernel.macho.trustcache')) == layout.STOCK and
                sha(dest/'mach.development.bcm2837') == NATIVE and
                all((dest/n).read_text() == v for n, v in files.items()) and
                rows == wide.members(dest) and t.build.members(rows) == MEMBERS, 'wrong wide image closure')
        syms = sites(work, trace_console=True)
        require(prior is None or syms == prior, 'other wide twin symbols')
        prior = syms


def command_line(mode):
    arg = t.args('default')
    require(mode in MODES and arg.count('vc-text=1') == 1, 'invalid console mode')
    return arg.replace('vc-text=1', 'vc-text=0') if mode == 'graphics' else arg


def stage(d, mode, *, trace_console=False):
    require(d.parent == WORK and cal.private(d) and not any(d.iterdir()), 'not a fresh wide staging area')
    _, files = span.stage(d, t.gop.sim.OUT, 'ramfb')
    image = layout.fileset(WORK)
    info = json.loads(image.with_name('verified.json').read_bytes())
    esp = d/'synthetic/EFI'
    require(sha(esp/KEY) == files[KEY] == span.FILESET and sha(image) == info['sha256'] == IMAGE and
            (esp/MENU).read_text() == span.c2.CONFIG.format(args=span.ARGS), 'other input')
    (esp/KEY).unlink()
    shutil.copyfile(image, esp/KEY)
    (esp/KEY).chmod(0o400)
    (esp/MENU).unlink()
    with (esp/MENU).open('x') as f:
        f.write(span.c2.CONFIG.format(args=command_line(mode)))
    (esp/MENU).chmod(0o400)
    syms = sites(WORK, trace_console=trace_console)
    argv = cal.guest.command(d, info, syms, {}, False, trace=True)
    argv.extend(a for event in t.gic.EVENTS for a in ('-trace', 'enable='+event))
    argv.extend(['-icount', 'shift=3,align=off,sleep=on'])
    argv[argv.index('stdio')] = 'file:serial.log'
    argv = list(map(str, screen.capture_args(argv)))
    require(argv[argv.index('-dfilter')+1] == ','.join(f'{pc:#x}+4' for pc in (wide.PHYSICAL, *syms.values())),
            'incomplete filters')
    rec = {'argv': argv, 'symbols': syms, 'files': files | {KEY: IMAGE, MENU: sha(esp/MENU)}, 'console': mode}
    old.check_files(d, rec)
    return rec


def capture(d, rec):
    path = d/'anon.ram'
    stops = {f' PC={rec["symbols"][k]:016x} '.encode(): k for k in HALT}
    with (contextlib.ExitStack() as cleanup, stream.sink(d, packed=rec['console'] == 'text') as read,
          (d/'qemu.log').open('xb') as log, path.open('x+b') as ram):
        cleanup.callback(path.unlink, missing_ok=True)
        os.fchmod(ram.fileno(), 0o600)
        ram.truncate(screen.RAM)
        with subprocess.Popen(rec['argv'], cwd=d, stdin=subprocess.DEVNULL, stdout=log, stderr=log) as guest:
            try:
                # Text traces also include each 8x16 character. Keep a separate bounded host budget;
                # exhausting it does not establish a guest fault or a last displayed status.
                deadline = time.monotonic()+(360 if rec['console'] == 'text' else 180)
                tail = b''
                while time.monotonic() < deadline:
                    require(guest.poll() is None and shutil.disk_usage(d).free > 9 << 30, 'guest exited or space low')
                    chunk = tail+read()
                    if b' PC=' in chunk and path.exists():
                        st = os.fstat(ram.fileno())
                        require(os.path.samestat(st, path.lstat()) and st.st_nlink == 1 and st.st_size == screen.RAM,
                                'RAM identity changed')
                        path.unlink()
                    hit = {what for key, what in stops.items() if key in chunk}
                    if hit:
                        require(hit == {STOP} and not path.exists(), 'unexpected terminal: '+str(hit))
                        frame = os.pread(ram.fileno(), wide.SIZE, wide.START-screen.BASE)
                        require(len(frame) == wide.SIZE, 'short aperture')
                        with (d/'banks.bin').open('xb') as f:
                            f.write(frame)
                        return guest.pid
                    tail = chunk[-44:]
                raise TimeoutError('no terminal root-loop marker')
            finally:
                if guest.poll() is None:
                    guest.terminate()
                try:
                    guest.wait(timeout=6)
                except subprocess.TimeoutExpired:
                    guest.kill()
                    guest.wait()


def create(mode, *, trace_console=True):
    require(mode in MODES and os.geteuid() and shutil.disk_usage(WORK).free > (10 << 30)+(640 << 20), 'non-root and free space')
    label = 'ledger-console-' if trace_console else 'ledger-frame-'
    ledger = Path(tempfile.mkdtemp(prefix=label+mode+'-', dir=WORK))
    print('ledger:', ledger.name, flush=True)
    with tempfile.TemporaryDirectory(dir=WORK) as tmp:
        d = Path(tmp)
        rec = stage(d, mode, trace_console=trace_console)
        try:
            rec['qemu_pid'] = capture(d, rec)
            old.check_files(d, rec)
            require(not os.path.lexists(d/'anon.ram'), 'retained RAM')
        finally:
            for name in ((stream.PACKED, *LOGS[1:]) if mode == 'text' else LOGS):
                if (d/name).is_file():
                    (d/name).rename(ledger/name)
    with (ledger/'run.json').open('x') as f:
        json.dump(rec, f, indent=2)
        f.write('\n')
    print(mode, sha(ledger/'run.json'), flush=True)


if __name__ == '__main__':
    os.umask(0o077)
    require(len(sys.argv) == 1, 'two fixed guests only')
    qualify()
    for mode in MODES:
        create(mode)
