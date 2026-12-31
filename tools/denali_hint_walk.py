"""QEMU only. Compare the final kernel mappings at the restored S049 stop, never on the Surface."""
import contextlib
import json
import os
import select
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import denali_hint_local as local
import denali_hint_tcg as guest
from denali_hint_local import BASE, PROFILE, build, layout, prior
from denali_hint_tcg import HALT, STOP, screen, span
from r0 import require, sha
from sources import ROOT

TWINS = tuple(ROOT/'build'/('hint-local-tcg-'+name) for name in ('gffybcgb', '9v5yjhey'))
IMAGE = '08b381884fb86ac9badb7e39ad7e5a35b4cb741a0d9b3f2aa40046c4c0b3dae2'
NATIVE = '8c95c1b782c3430f044b4953b1302344eab280b048a10f6fdc79d5df7a53ca7f'
OBJECT = 'ef7b9f339d01a31c374ced13ddcb6ee57e8344eae7d54c732a699ef74d4ac0a7'
MEMBERS = '15709167e0093d7ba7da5d0921fb19eaef0ec2dc7045a751c0025ff1e06e7ba0'
CASES = {'local': 'default', 'global': 'zero', 'explicit': 'one'}
PHYS = 0x48004000
MASK = 0xfffffffff000
GLOBALS = {'_cpu_ttep': 0xdd5248, '_gPhysBase': 0xdd6108, '_gVirtBase': 0xdd6118,
           '_use_contiguous_hint': 0xdd6020, '_kva_active': 0xdd6040}
RANGES = {'prelink': (0x8000, 0xdc0000), 'const': (0xdc0000, 0xefc000),
          'plk_const': (0xf00000, 0x1ac8000), 'exec': (0x4920000, 0x531c000)}
CODE = 0x4b88c98


def qualify():
    original = layout.fileset(BASE).read_bytes()
    expected = local.source()
    before = (BASE/PROFILE/'link.filelist').read_text().splitlines()
    mapped = layout.symbols(layout.WINDOWS[0], {*GLOBALS, prior.PROTECT, '_arm_vm_prot_init'})
    require(all(mapped[k] == (v-0xdc0000+0x19c000, 8) for k, v in GLOBALS.items()), 'different globals')
    for w in TWINS:
        p = w/PROFILE
        image = layout.fileset(w)
        paths = (p/'link.filelist').read_text().splitlines()
        require(prior.cal.private(w) and sha(image) == IMAGE and sha(p/'mach.development.bcm2837') == NATIVE and
                sha(image.with_name('kernel.macho.trustcache')) == layout.STOCK and
                (p/'arm_vm_init.c').read_text() == expected and sha(p/'arm_vm_init.o') == OBJECT and
                paths == [str(p/'arm_vm_init.o') if x == str(BASE/PROFILE/'arm_vm_init.o') else x for x in before]
                and build.members(paths) == MEMBERS and prior.addresses(w) == prior.addresses(BASE),
                'other twin build or linked addresses')
    data = layout.fileset(TWINS[0]).read_bytes()
    outer, inner = layout.segments(data, 0, 12), layout.segments(data, 0x198000, 2)
    local.nested(outer, inner)
    require(outer == layout.segments(original, 0, 12) and inner == layout.segments(original, 0x198000, 2) and
            inner['__DATA_CONST'] == (0xdc0000, 0x13c000) and outer['__DATA_CONST'] == (0xdc0000, 0xd08000)
            and inner['__LASTDATA_CONST'] == (0xefc000, 0x4000), 'different regions')
    lo, n = inner['__TEXT_EXEC']
    start, size = mapped['_arm_vm_prot_init']
    require((lo, lo+n) == RANGES['exec'] and start+0x4648000 <= CODE < start+size+0x4648000 and
            data[lo:CODE] == original[lo:CODE] and data[CODE+4:lo+n] == original[CODE+4:lo+n] and
            original[CODE:CODE+4] == bytes.fromhex('66008052') and data[CODE:CODE+4] == bytes.fromhex('26008052'),
            'expected only MOV w6,3 to MOV w6,1 in nested executable')
    layout.branch(data, CODE+4, mapped[prior.PROTECT][0]+0x4648000)


def recipe(path, case):
    rec = guest.recipe(path, CASES[case])
    if case != 'global':
        target = path/'synthetic/EFI'/prior.KEY
        require(sha(target) == prior.WIN_IMAGE, 'missing narrow baseline')
        target.unlink()
        shutil.copyfile(layout.fileset(TWINS[0]), target)
        target.chmod(0o400)
        require(sha(target) == IMAGE, 'other local image')
        rec['files'][prior.KEY] = IMAGE
    return rec | {'walk_case': case}


def offsets():
    for lo, hi in RANGES.values():
        yield from range(lo, hi, 4096)


def entries(read, root):
    # Three levels. The linked helper uses exactly 8/9/9 index bits and 4 KiB pages.
    # Only record the words actually encountered in the specified ranges.
    lookup = {}
    def load(pa):
        require(screen.BASE <= pa < screen.BASE+screen.RAM and not pa & 7, 'out of guest bounds')
        if pa not in lookup:
            lookup[pa] = read(pa)
        return lookup[pa]

    for off in offsets():
        va = span.VA+off
        l1 = load(root+8*((va >> 30) & 255))
        require(l1 & 3 == 3, 'bad first level')
        l2 = load((l1 & MASK)+8*((va >> 21) & 511))
        if l2 & 3 == 3:
            load((l2 & MASK)+8*((va >> 12) & 511))
        else:
            require(l2 & 3 == 1, 'invalid L2')
    return lookup


def sample(fd):
    def read(pa):
        require(screen.BASE <= pa < screen.BASE+screen.RAM and not pa & 7, 'outside guest')
        return struct.unpack('<Q', os.pread(fd, 8, pa-screen.BASE))[0]

    values = {key: read(PHYS+off) for key, off in GLOBALS.items()}
    require(values['_gPhysBase'] == PHYS and values['_gVirtBase'] == span.VA and values['_kva_active'] == 1 and
            values['_use_contiguous_hint'] in (0, 1) and not values['_cpu_ttep'] & 4095, 'unexpected guest globals')
    words = entries(read, values['_cpu_ttep'])
    return {'globals': values, 'words': [[p, v] for p, v in sorted(words.items())]}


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
                            require(hit == {STOP} and not path.exists(), 'unexpected terminal or RAM file')
                            walk = sample(ram.fileno())
                            require(sample(ram.fileno()) == walk, 'mapping changed during capture')
                            with (d/'walk.json').open('x') as out:
                                json.dump(walk, out, separators=(',', ':'))
                                out.write('\n')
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
    require(case in CASES and os.geteuid() and shutil.disk_usage(TWINS[0]).free > 12 << 30, 'private guest only')
    ledger = Path(tempfile.mkdtemp(prefix='ledger-walk-'+case+'-', dir=TWINS[0]))
    print('ledger:', ledger.name, flush=True)
    with tempfile.TemporaryDirectory(dir=TWINS[0]) as folder:
        d = Path(folder)
        rec = recipe(d, case)
        prior.old.check_files(d, rec)
        try:
            rec['qemu_pid'] = capture(d, rec)
        finally:
            for k in ('cpu.log', 'qemu.log', 'banks.bin', 'serial.log', 'walk.json'):
                if (d/k).exists():
                    (d/k).rename(ledger/k)
        prior.old.check_files(d, rec)
        require(not os.path.lexists(d/'anon.ram'), 'retained RAM')
    with (ledger/'run.json').open('x') as f:
        json.dump(rec, f, indent=2)
        f.write('\n')
    print(case, sha(ledger/'run.json'), flush=True)
    return ledger


if __name__ == '__main__':
    require(len(sys.argv) == 1, 'fixed cases only')
    os.umask(0o077)
    qualify()
    for variant in CASES:
        collect(variant)
