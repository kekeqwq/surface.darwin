"""Two independent diskless TCG gates: actual field early stop and narrow S049 interval."""
import argparse
import json
import os
import re
import shutil
import struct
import subprocess
import tempfile
import time
from pathlib import Path

import denali_interval_layout as layout
import denali_interval_pins as pins
import denali_lockdown_tcg as old
import denali_vm_tcg as early
from denali_interval import PROFILE, STEPS
from denali_lockdown_tcg import (
    ALLOC,
    BOOT,
    DRAW,
    FINALIZE,
    FREE,
    LOCK,
    LOG,
    MARK,
    MBUF,
    PROTECT,
    RELEASE,
    REMOVE,
    REPLACE,
    REPORT,
    STOP,
    TAGS,
    VM,
    c2,
    cal,
    gop,
    records,
    span,
)
from r0 import require, sha

KEY = 'UniXNU/Payloads/kernel.macho'
FIELD, WINDOW = layout.FIELDS[0], layout.WINDOWS[0]
LOGS = {FIELD: ('serial.log', 'qemu.log', 'trace.log', 'frame.ppm'), WINDOW: old.LOGS}
PREVIOUS = old.WORK/'ledger-lockdown-pmho3kiy'
PREVIOUS_PIN = '1023a159473e439697598d310cf72c8565ef860ce16ad8bcd4cd65c75e8fd4e0'
PAINT = (MARK, VM, REPORT, DRAW, 'draw.return')


def stage(d, work):
    require(work in LOGS and cal.private(d) and not any(d.iterdir()), 'other source or used directory')
    _, files = span.stage(d, gop.sim.OUT, 'ramfb')
    image = layout.fileset(work)
    info = json.loads(image.with_name('verified.json').read_bytes())
    target = d/'synthetic/EFI'/KEY
    require(sha(target) == files[KEY] == span.FILESET and sha(image) == info['sha256'] ==
            (pins.IMAGE if work == FIELD else layout.WIN_IMAGE), 'changed kernel')
    target.unlink()
    shutil.copyfile(image, target)
    target.chmod(0o400)
    require(sha(target) == info['sha256'], 'other staged fileset')
    symbols = {}
    if work == FIELD:
        end = pins.PCS[-1]-span.VA
        with image.open('rb') as f:
            f.seek(end)
            require(f.read(12) == bytes.fromhex('9f3f03d55f2003d5ffffff17'), 'bad early WFE')
        argv = cal.guest.command(d, info, {}, {}, False, trace=False)
        argv.extend(['-D', 'trace.log', '-d', 'exec,nochain', '-dfilter',
                     ','.join(f'{pc:#x}+4' for pc in dict.fromkeys(pins.PCS)), '-qmp', 'unix:qmp.sock,server=on,wait=off'])
    else:
        extra = (*gop.EXTRA, *old.EXTRA)
        symbols = c2.addresses(work/PROFILE/'mach.development.bcm2837', 0x4648000, extra)
        keys = set(extra) | {BOOT, LOCK, REMOVE}
        mapped = layout.symbols(work, keys)
        require(all(symbols[k] == span.VA+0x4648000+mapped[k][0] for k in keys), 'different linked callers')
        points = layout.calls(image.read_bytes(), mapped, narrow=True)
        symbols.update({name: span.VA+pos for name, pos in points.items()})
        require(len(set(symbols.values())) == len(symbols) and span.ENTRY not in symbols.values(), 'aliased PC')
        argv = cal.guest.command(d, info, symbols, {}, False, trace=True)
        argv.extend(['-icount', 'shift=3,align=off,sleep=on'])
        argv = gop.screen.capture_args(argv)
    argv[argv.index('stdio')] = 'file:serial.log'
    return {'argv': list(map(str, argv)), 'symbols': symbols, 'files': files | {KEY: info['sha256']}}


def early_trace(raw):
    return tuple(int(pc, 16) for pc in re.findall(rb'\[[0-9a-f]+/([0-9a-f]+)/', raw))


def first_cpu(d, rec):
    trace = d/'trace.log'
    with (d/'qemu.log').open('xb') as log, subprocess.Popen(rec['argv'], cwd=d, stdin=subprocess.DEVNULL,
                                                             stdout=log, stderr=log) as proc:
        try:
            deadline = time.monotonic()+75
            while proc.poll() is None and time.monotonic() < deadline:
                require(shutil.disk_usage(d).free > 11 << 30 and all(not f.exists() or f.stat().st_size < 1 << 20
                        for f in (trace, d/'serial.log')), 'capture budget')
                if trace.exists() and pins.PCS[-1] in early_trace(trace.read_bytes()):
                    require(early_trace(trace.read_bytes()) == pins.PCS, 'early trace mismatch')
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
    ledger = Path(tempfile.mkdtemp(prefix='ledger-interval-', dir=work))
    print('ledger:', ledger, flush=True)
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        d = Path(tmp)
        rec = stage(d, work)
        old.check_files(d, rec)
        rec['qemu_pid'] = (first_cpu if work == FIELD else gop.capture)(d, rec)
        old.check_files(d, rec)
        require(not os.path.lexists(d/'anon.ram'), 'temporary RAM retained')
        for name in LOGS[work]:
            (d/name).rename(ledger/name)
    with (ledger/'run.json').open('x') as f:
        json.dump(rec, f, indent=2)
        f.write('\n')
    return ledger


def pixels(raw):
    count = gop.pixels(raw)
    for y in range(32):
        off = (32+y)*3200+640*4
        require(raw[off:off+640] == (struct.pack('<I', 0xff20e040)*12 + struct.pack('<I', 0xff000000)*4)*10,
                'missing interval tile or changed guard')
    return count+32*160


def order():
    def sample(step):
        return [*PAINT, f's{step}.return']
    return [REMOVE, RELEASE, RELEASE, RELEASE, *sample(48), *sample(126), MBUF, *TAGS, 'mbuf.return',
            *sample(127), LOG, 'log.return', *sample(128), LOCK, FINALIZE, *sample(129), RELEASE, 'prefix.return',
            *sample(130), PROTECT, 'prelink.return', PROTECT, 'plkdata.return', *sample(131), ALLOC, 'alloc.return',
            REPLACE, 'stack.return', *sample(132), RELEASE, 'bootdata.return', *sample(133), PROTECT, 'dataconst.return',
            'finalize.return', *sample(134), FREE, 'deferred.return', *sample(135), 'lock.return', *PAINT, STOP]


def interval(rows, syms, geometry):
    names = [r.name for r in rows]
    require(names.count(REMOVE) == 1 and 's49.return' not in names and
            not set(names).intersection(('_kernel_list_tests', '_kernel_do_post', *gop.HALT[:-1])), 'late execution')
    tail = rows[names.index(REMOVE):]
    require([r.name for r in tail] == order(), 'unexpected interval sequence')
    require(all(r.psr == (0x3c4 if r.name in PAINT[1:] else 0x204) for r in tail), 'mask drift')
    for key, (_, _, target) in (layout.RETURNS | {'draw.return': (MARK, 0x74, VM)}).items():
        src = [i for i, r in enumerate(tail) if r.name == target and r.lr == syms[key]]
        dst = [i for i, r in enumerate(tail) if r.name == key]
        require(len(src) == (12 if key == 'draw.return' else 1), 'wrong call frame: '+key)
        if key != 's49.return':
            require(len(src) == len(dst) and all(i < j and tail[i].frame == tail[j].frame
                    for i, j in zip(src, dst, strict=True)), 'wrong continuation: '+key)
    marks = [r for r in tail if r.name == MARK]
    boot = tail[0].frame
    frames = {k: next(r.frame for r in tail if r.name == key) for k, key in
              ((BOOT, REMOVE), (LOCK, FINALIZE), (FINALIZE, ALLOC))}
    require(len(set(frames.values())) == 3 and all(r.frame == frames[owner] for owner, group in layout.MARKS.items()
            for r in marks if r.w0 in group) and all(r.frame == boot for r in tail if r.name in
            (MBUF, TAGS[-1], LOG, LOCK, 'lock.return')), 'other caller')
    require([r.w0 for r in marks] == [48, *STEPS, 49] and tail[-1].w0 == 49 and tail[-1].lr == syms[MARK]+0xa0,
            'stage number or stop drift')
    bootargs = next(r.args[0] for r in tail if r.name == FINALIZE)
    queries = []
    for i, r in enumerate(tail):
        if r.name != MARK:
            continue
        vm, report, draw, returned = tail[i+1:i+5]
        step = r.w0
        # Query receives the internal lower-bank slot, not the requested status.
        # Verify both real status arguments separately; slot 50 is NOT S050.
        slot = 50 if step in STEPS else step
        require(r.lr == syms[f's{step}.return'] and vm.args[:2] == (bootargs, step) and returned.w0 == 1 and
                report.args == (slot, 7, 0 if step in (134, 135, 49) else 7, 50) and
                draw.args == (0x3e800000, 800, 0, step),
                'tile, translation or restore mismatch')
        queries.append(list(report.args))
    tags = [r for r in tail if r.name in TAGS]
    require(all(r.lr == syms[MBUF]+0xdc+4*i and r.frame == tags[0].frame != boot for i, r in enumerate(tags[:-1]))
            and tags[-1].lr == syms['mbuf.return'] and [r.args[0] for r in tail if r.name == LOG] == [span.VA+0x1f44ad],
            'different tag or log sequence')
    alloc, replace, deferred = (r for r in tail if r.name in (ALLOC, REPLACE, FREE))
    require(alloc.args[0] == replace.args[0] != 0 and alloc.frame == replace.frame and
            deferred.args[0] and deferred.args[1] == 0 and deferred.frame == frames[LOCK], 'stack or deferred list')
    release = [r for r in tail if r.name == RELEASE]
    protect = [r for r in tail if r.name == PROTECT]

    def region(r):
        return r.args[0]-span.VA, r.args[1]

    require(release[3].args[1] == 0 and [region(r) for r in (*release[:3], release[4])] ==
            [geometry[k] for k in ('KLD', 'KLDDATA', 'LINKEDIT', 'BOOTDATA')] and
            [region(r) for r in protect] == [geometry[k] for k in ('PRELINK_TEXT', 'PLK_DATA_CONST', 'DATA_CONST')] and
            all(r.args[2:] == (0, 1) and r.frame == alloc.frame for r in protect), 'different protection ranges')
    return {'events': order(), 'steps': [r.w0 for r in marks], 'queries': queries,
            'draw_returns': [r.w0 for r in tail if r.name == 'draw.return'], 'lock_return_pc_seen': True,
            's49_return_pc_seen': False, 'tag_registrations': len(tags), 'prefix_release_bytes': release[3].args[1]}


def compare(d, rec):
    require(sha(PREVIOUS/'verified.json') == PREVIOUS_PIN, 'other narrow baseline')
    ref = json.loads((PREVIOUS/'verified.json').read_bytes())
    require(all(sha(PREVIOUS/k) == v for k, v in ref['capture'].items()), 'other baseline logs')
    before, irq = records((PREVIOUS/'cpu.log').read_text(), json.loads((PREVIOUS/'run.json').read_bytes())['symbols'])
    rows, now = records((d/'cpu.log').read_text(), rec['symbols'])
    require(not irq and not now, 'unexpected IRQ or PSCI')
    def prefix(items):
        return [(r.name, r.psr) for r in items[:[r.name for r in items].index(REMOVE)]]

    require(len(rows) == 531 and prefix(before) == prefix(rows) and [r.w0 for r in rows if r.name == MARK] ==
            [r.w0 for r in before if r.name == MARK][:-1]+[*STEPS, 49], 'changed prelude')
    require([r.args for r in rows if r.name == DRAW] == [(0x3e800000, 800, 0, n) for n in (46, 47, 48, *STEPS, 49)]
            and [r.args for r in rows if r.name == REPORT][:2] == [(46, 7, 7, 50), (47, 7, 7, 50)] and
            [(r.args[:2], r.psr) for r in rows if r.name == '_denali_return_save'] == [((0, 11), 0x204)],
            'wrong initial screens or original return')
    geometry = old.ranges()
    data = layout.fileset(WINDOW).read_bytes()
    base = old.IMAGE.read_bytes()
    for pos, kind in ((0, 12), (0x198000, 2)):
        require(layout.segments(data, pos, kind) == layout.segments(base, pos, kind), 'changed VM geometry')
    require(data[0x1f44ad:0x1f44be] == b'machine_lockdown\0', 'wrong message')
    result = interval(rows, rec['symbols'], geometry)
    return {'filtered_records': len(rows), 'prelude_records': len(prefix(rows)), 'interval': result,
            'verified_pixels': pixels((d/'banks.bin').read_bytes()), 'reference': PREVIOUS_PIN}


def verify(d, *, replay):
    work = d.parent
    require(work in LOGS and d.name.startswith('ledger-interval-') and cal.private(d), 'not an interval capture')
    files = (*LOGS[work], 'run.json')
    require(all((d/k).resolve(strict=True) == d/k and (d/k).is_file() and (d/k).stat().st_uid == os.getuid() and
            (d/k).stat().st_nlink == 1 and (d/k).stat().st_mode & 0o777 == 0o600 and 0 < (d/k).stat().st_size < 12 << 20
            for k in files), 'wrong log shape')
    rec = json.loads((d/'run.json').read_bytes())
    pid = rec.pop('qemu_pid')
    with tempfile.TemporaryDirectory(dir=work) as folder:
        require(type(pid) is int and pid > 0 and rec == stage(Path(folder), work), 'other TCG recipe')
    require(re.fullmatch(r'qemu-system-aarch64: terminating on signal 15 from pid [1-9][0-9]* \([^\n]*\)\n',
                         (d/'qemu.log').read_text()), 'unexpected termination')
    result = {'image': rec['files'][KEY], 'qemu_pid': pid, 'normalized_efi': rec['files'],
              'capture': {k: sha(d/k) for k in files}}
    if work == FIELD:
        require(early_trace((d/'trace.log').read_bytes()) == pins.PCS and
                b'window head=0xA878000' in (d/'serial.log').read_bytes(), 'early VM mismatch')
        result.update(filtered_pcs=list(map(hex, pins.PCS)), tile_rgb_sha256=early.pixels((d/'frame.ppm').read_bytes(), split=True))
    else:
        result.update(compare(d, rec))
    output = d/'verified.json'
    raw = json.dumps(result, sort_keys=True, indent=2)+'\n'
    if replay:
        require(not output.is_symlink() and output.read_text() == raw, 'raw replay mismatch')
    else:
        with output.open('x') as f:
            f.write(raw)
    print('verified:', sha(output), flush=True)
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--capture', choices=('field', 'window'))
    group.add_argument('--replay', type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    require(os.geteuid() and shutil.disk_usage(FIELD).free > 12 << 30, 'non-root and free space')
    layout.verify()
    path = create(FIELD if args.capture == 'field' else WINDOW) if args.capture else args.replay.absolute()
    verify(path, replay=not args.capture)
