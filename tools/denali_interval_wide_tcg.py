"""No board inputs. Read the two logical 2880-wide banks inside a diskless virt guest's 800x600 ramfb."""
import argparse
import contextlib
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

import denali_interval_bundle as release
import denali_interval_console as console
import denali_interval_pixels as pixels
import denali_interval_stream as stream
import denali_interval_wide as wide
from denali_interval_tcg import (
    BOOT,
    DRAW,
    LOCK,
    MARK,
    REMOVE,
    REPORT,
    STOP,
    VM,
    c2,
    cal,
    gop,
    old,
    records,
    span,
)
from denali_interval_wide import PHYSICAL, PROFILE, SCREEN, layout, tcg
from r0 import require, sha
from sources import ROOT

WORK = ROOT/'build/interval-wide-o4vh4qyc'
PAIR = ROOT/'build/interval-wide-gxol62e8'
MAPS = {WORK: '671cbf27294dfa02a47bf0c07be2214a7126bdf11d72cbc7808d761ecf3a0a5e',
        PAIR: '947c6a80f6152bb1bf5901fd6571ac88f1020c1ba8f076ef381bf4f364e53ea0'}
IMAGE = '73c98fca6c4356b7d1b9fa0c95d90332de8d05a08d8aa5edcb9ad4b5554d1c82'
KERNEL = 'ab52276d5f87c83d5399732e46fa3faac2277d957a02b65f7be03919da2e4647'
OBJECTS = {'start.o': 'd260e4ed4c2a098a2af778774a6e8b6394625f27fbb46c6d5600cf8a57d5610d',
           'arm_init.o': '8952655bd142c35163c6e2ebca25cb67bd28834b5e26b6ba10e9ea1ed101609e'}
MEMBERS = '012fcfa1302e07f0420ab6908eda8daa5d72b080e70ec4a605ba6d05727fed4c'
REPORT_PIN = '19373ec6506d97a10376e425906a68364fdc1ae7cb132d65c134cd4e5790d92a'
RGB, READ, WIRE = '_denali_wide_rgb', '_denali_wide_readback', '_denali_return_draw'
EXTRA = (*gop.EXTRA, *old.EXTRA, WIRE, READ, RGB)
LOGS = ('cpu.log', 'serial.log', 'qemu.log', 'banks.bin')
CONSOLE = console.CONSOLE
SLIDE = '_arm_vm_physmap_slide'
SLIDE_LR = (0x4b8bb44, 0x4b8c430)  # narrow, wide: +0x240 in the same function
TOP_OFFSET = 0x8878000
TWIG = 2 << 20
SLACK = 32 << 20
XNU = wide.field.TREE/'.cache/xnu-work'
SOURCE_PINS = {
    wide.BASE/'arm_vm_init.c': 'ebc2e8da5b0766272d1f1fa1caf1e527b998648c26d3287a5767ceeadf000d37',
    XNU/'osfmk/arm64/proc_reg.h': '5bdb14d2cc33dfa5d771f81794dea0a961801331be519904c02fdc6141f57ab5',
    XNU/'pexpert/arm/pe_init.c': 'dbd806a1c6dc82ccbbcd2238c1376a9aaf46c016eae1a1260b1a253dfe606565',
    XNU/'pexpert/pexpert/pexpert.h': 'ac8e38e00647ad7165a539cd4719cec4ab341668abe85d49e15ac9be6c672fbc',
    XNU/'osfmk/console/video_console.c': 'e6196daa2cb7d9c7ae080f3a75e70f5f63da5e9cea11f7d32bf3f24efb08cea5',
    XNU/'osfmk/console/serial_console.c': '66c1d4c709836891be5fd6cc858cab400ad627a02591b45369024cdc43b45c36',
    XNU/'osfmk/console/iso_font.c': SCREEN.FONT,
    span.CORE/'package/UniXNUPkg/Library/UniXNULib/Ui.c': 'f0a02272caa05786ef4c8deb1705d183c103482663b27ca5dd6a881e704c96e8'}
MODES = ('graphics', 'text')
CONFIG = 'UniXNU/unixnu.toml'
GRAPHICS_PIN = '77510bfec12c7aa367181a6824f14494ba2ad43fb195d123759cd417baf04339'
PILOT = WORK/'ledger-wide-h0ikk3z2'
PILOT_RUN = '74477c7ea9b5a392304ee295d8f5c07c7c8c6e69d5b751a699c19fe338fc71e1'


def slide_site(data, mapped, *, narrow):
    owner, length = mapped[SLIDE]
    lr = SLIDE_LR[0 if narrow else 1]
    require(0x240 < length and owner+0x4648000+0x240 == lr, 'different physmap slide caller')
    layout.branch(data, lr-4, mapped[old.PROTECT][0]+0x4648000)


def sites(work, *, with_console=False):
    dest = work/PROFILE
    data = layout.fileset(work).read_bytes()
    path = dest/'mach.development.map'
    require(sha(path) == MAPS[work] and hashlib.sha256(data).hexdigest() == IMAGE, 'other map or collection')
    extra = EXTRA+CONSOLE if with_console else EXTRA
    syms = c2.addresses(dest/'mach.development.bcm2837', 0x4648000, extra)
    keys = set(extra) | {BOOT, LOCK, REMOVE, '__start', '_start_first_cpu', SLIDE, '_gc_scroll_up', '_denali_window_query'}
    mapped = {}
    for a, n, key in re.findall(r'^0x([A-F0-9]+)\s+0x([A-F0-9]+)\s+\[ *\d+\] (\S+)$', path.read_text(errors='replace'),
                                re.MULTILINE):
        if key in keys:
            require(key not in mapped, 'repeated symbol')
            mapped[key] = int(a, 16)-layout.VA, int(n, 16)
    require(set(mapped) == keys and all(a+0x4648000+span.VA == syms[k] for k, (a, _) in mapped.items() if k in syms)
            and syms['__start'] == wide.ENTRY and PHYSICAL == span.PA+wide.ENTRY-span.VA == 0x4cb98488,
            'map, nm or relocated entry drift')
    layout.branch(data, wide.ENTRY-span.VA, mapped['_start_first_cpu'][0]+0x4648000, 5)
    for owner, off, target in ((VM, 0x3a4, DRAW), (VM, 0x518, WIRE), (VM, 0x52c, READ), (READ, 0x94, RGB)):
        require(off < mapped[owner][1], 'not inside observer')
        layout.branch(data, syms[owner]-span.VA+off, syms[target]-span.VA)
    slide_site(data, mapped, narrow=False)
    scroll, length = mapped['_gc_scroll_up']
    require(scroll+0x4648000 < console.SCROLL < scroll+0x4648000+length and
            mapped['_denali_window_query'][0]+0x4648000+0x154 == syms[VM]-span.VA+0x6c0, 'different query or painter')
    layout.branch(data, syms[VM]-span.VA+0x6bc, syms[REPORT]-span.VA)
    if with_console:
        for site, key in (console.INIT_CALLS | dict.fromkeys(console.PAINTERS, console.PAINT)).items():
            layout.branch(data, site-4, syms[key]-span.VA)
    points = layout.calls(data, mapped, narrow=True)
    syms.update({k: span.VA+v for k, v in points.items()})
    require(len(set(syms.values())) == len(syms) and not {span.ENTRY, PHYSICAL}.intersection(syms.values()), 'PC collision')
    return syms


def qualify():
    require(os.geteuid() and shutil.disk_usage(ROOT).free > 12 << 30 and len(MAPS) == 2, 'space or twin missing')
    layout.verify()
    require(all(sha(p) == pin for p, pin in SOURCE_PINS.items()), 'changed physmap or console sources')
    files = wide.sources()
    twin = None
    for work in MAPS:
        dest = work/PROFILE
        image = layout.fileset(work)
        require(cal.private(work) and sha(image.with_name('verified.json')) == REPORT_PIN and
                sha(image.with_name('kernel.macho.trustcache')) == layout.STOCK and
                sha(dest/'mach.development.bcm2837') == KERNEL and
                all(sha(dest/k) == v for k, v in OBJECTS.items()) and
                all((dest/k).read_text() == v for k, v in files.items()), 'other build')
        rows = (dest/'link.filelist').read_text().splitlines()
        require(rows == wide.members(dest) and hashlib.sha256(b''.join(bytes.fromhex(sha(Path(p))) for p in rows)).hexdigest()
                == MEMBERS, 'changed member list')
        syms = sites(work, with_console=True)
        require(twin is None or twin == syms, 'different relocated sites')
        twin = syms
    require(sha(release.WINDOW/'verified.json') == release.WINDOW_PIN, 'different narrow reference')
    ref = json.loads((release.WINDOW/'verified.json').read_bytes())
    require(all(sha(release.WINDOW/k) == v for k, v in ref['capture'].items()), 'reference logs drift')
    base = layout.fileset(tcg.WINDOW).read_bytes()
    data = layout.fileset(WORK).read_bytes()
    slide_site(base, layout.symbols(tcg.WINDOW, (SLIDE, old.PROTECT)), narrow=True)
    # This sibling is 16 KiB larger than the original span_image.KERNEL. Do not use span.TOP here.
    require(len(base) == len(data) == 0x8804000 and span.PA+len(data) == 0x50808000 and
            (len(data)+5*span.PAGE+span.TRUST_SIZE+16383) & -16384 == TOP_OFFSET and
            TOP_OFFSET+SLACK == 0xa878000, 'other top of kernel data')
    for offset, kind in ((0, 12), (0x198000, 2)):
        require(layout.segments(data, offset, kind) == layout.segments(base, offset, kind), 'different memory geometry')
    require(data[0x1f44ad:0x1f44be] == b'machine_lockdown\0', 'other log')
    return ref


def command_line(mode):
    require(mode in (*MODES, 'pilot') and span.ARGS.count('vc-text=1') == 1, 'not a fixed console case')
    return span.ARGS.replace('vc-text=1', 'vc-text=0') if mode == 'graphics' else span.ARGS


def stage(d, ref, mode):
    require(cal.private(d) and d.parent == WORK and not any(d.iterdir()), 'fresh directory inside wide build required')
    _, files = span.stage(d, gop.sim.OUT, 'ramfb')
    target = d/'synthetic/EFI'/tcg.KEY
    image = layout.fileset(WORK)
    info = json.loads(image.with_name('verified.json').read_bytes())
    require(sha(target) == files[tcg.KEY] == span.FILESET and sha(image) == info['sha256'] == IMAGE and
            files | {tcg.KEY: ref['image']} == ref['normalized_efi'], 'different firmware or inputs')
    target.unlink()
    shutil.copyfile(image, target)
    target.chmod(0o400)
    original = c2.CONFIG.format(args=span.ARGS).encode()
    config = c2.CONFIG.format(args=command_line(mode)).encode()
    menu = d/'synthetic/EFI'/CONFIG
    require(menu.read_bytes() == original and len(config) == len(original), 'wrong synthetic menu')
    if mode == 'graphics':
        require(span.digest(config) == GRAPHICS_PIN and sum(a != b for a, b in zip(original, config, strict=True)) == 1,
                'not just the single console flag')
        menu.unlink()
        with menu.open('xb') as f:
            f.write(config)
        menu.chmod(0o400)
        files[CONFIG] = GRAPHICS_PIN
    symbols = sites(WORK, with_console=mode != 'pilot')
    args = cal.guest.command(d, info, symbols, {}, False, trace=True)
    args.extend(['-icount', 'shift=3,align=off,sleep=on'])
    args[args.index('stdio')] = 'file:serial.log'
    args = list(map(str, SCREEN.capture_args(args)))
    prior = json.loads((release.WINDOW/'run.json').read_bytes())['argv']
    i = args.index('-dfilter')+1
    require(args[i] == ','.join(f'{pc:#x}+4' for pc in (PHYSICAL, *symbols.values())) and
            args[:i]+args[i+1:] == prior[:i]+prior[i+1:], 'other QEMU recipe')
    rec = {'argv': args, 'symbols': symbols, 'files': files | {tcg.KEY: IMAGE}}
    if mode != 'pilot':
        rec['console'] = mode
    old.check_files(d, rec)
    return rec


def logs(mode):
    return (stream.PACKED, *LOGS[1:]) if mode == 'text' else LOGS


def capture(d, rec):
    """Unlink guest backing on first CPU record. Only the fixed logical display may be retained."""
    path = d/'anon.ram'
    stops = {f' PC={rec["symbols"][k]:016x} '.encode(): k for k in gop.HALT}
    with (contextlib.ExitStack() as cleanup, stream.sink(d, packed=rec['console'] == 'text') as read,
          (d/'qemu.log').open('xb') as log, path.open('x+b') as ram):
        cleanup.callback(path.unlink, missing_ok=True)
        os.fchmod(ram.fileno(), 0o600)
        ram.truncate(SCREEN.RAM)
        with subprocess.Popen(rec['argv'], cwd=d, stdin=subprocess.DEVNULL, stdout=log, stderr=log) as guest:
            try:
                # Text traces also include each 8x16 character. Keep a separate bounded host budget;
                # exhausting it does not establish a guest fault or a last displayed status.
                deadline = time.monotonic()+(360 if rec['console'] == 'text' else 180)
                tail = b''
                while time.monotonic() < deadline:
                    require(guest.poll() is None and shutil.disk_usage(d).free > 11 << 30, 'guest exited or space low')
                    chunk = tail+read()
                    if b' PC=' in chunk and path.exists():
                        st = os.fstat(ram.fileno())
                        require(os.path.samestat(st, path.lstat()) and st.st_nlink == 1 and st.st_size == SCREEN.RAM,
                                'RAM identity changed')
                        path.unlink()
                    hit = {what for key, what in stops.items() if key in chunk}
                    if hit:
                        require(hit == {STOP} and not path.exists(), 'unexpected terminal: '+str(hit))
                        frame = os.pread(ram.fileno(), wide.SIZE, wide.START-SCREEN.BASE)
                        require(len(frame) == wide.SIZE, 'short aperture')
                        with (d/'banks.bin').open('xb') as f:
                            f.write(frame)
                        return guest.pid
                    tail = chunk[-44:]
                raise TimeoutError('no stop after S049')
            finally:
                if guest.poll() is None:
                    guest.terminate()
                try:
                    guest.wait(timeout=6)
                except subprocess.TimeoutExpired:
                    guest.kill()
                    guest.wait()


def create(ref, mode):
    require(mode in MODES and os.geteuid() and shutil.disk_usage(WORK).free > 12 << 30, 'private console case only')
    ledger = Path(tempfile.mkdtemp(prefix='ledger-wide-'+mode+'-', dir=WORK))
    print('ledger:', ledger, flush=True)
    with tempfile.TemporaryDirectory(dir=WORK) as scratch:
        d = Path(scratch)
        rec = stage(d, ref, mode)
        try:
            rec['qemu_pid'] = capture(d, rec)
            old.check_files(d, rec)
            require(not os.path.lexists(d/'anon.ram'), 'RAM retained')
        finally:
            for name in logs(mode):
                if (d/name).is_file():
                    (d/name).rename(ledger/name)
    with (ledger/'run.json').open('x') as f:
        f.write(json.dumps(rec, indent=2)+'\n')
    return ledger


def slide_bounds():
    """For the zero-length prefix, then the tail, match physical offsets within a 4 KiB-granule L2 block."""
    top = span.VA+TOP_OFFSET

    def aligned(va, pa):
        return va+((pa-va) & (TWIG-1))

    def offset(seed_offset):
        prefix = aligned(top+seed_offset, span.PA)
        return aligned(prefix, span.PA+TOP_OFFSET)-top

    # The raw slide is page aligned and strictly below 1 GiB. The observed offset is after two alignments.
    return offset(0), offset((1 << 30)-span.PAGE)


def slide(row, *, narrow):
    start, length, offset, xn = row.args
    low, high = slide_bounds()
    require(row.name == old.PROTECT and row.lr == span.VA+SLIDE_LR[0 if narrow else 1] and row.psr == 0x3c4 and
            length == SLACK and xn == 1 and start-offset == span.VA+TOP_OFFSET and
            low <= offset <= high and offset % TWIG == 0, 'unbound early physmap adjustment')


def attributes(raw, pc):
    # clang omits the constant guarded argument in this private static function. X07 is not an observation of it.
    selected = [b for b in raw.split(' PC=')[1:] if b.startswith(f'{pc:016x} ')]
    flags = [tuple(int(v, 16) for v in re.findall(r'\bX0[456]=([0-9a-f]{16})\b', block)) for block in selected]
    require(len(flags) == 26 and all(len(row) == 3 for row in flags) and flags[-4:] == [(0, 1, 3)]+[(2, 1, 1)]*3,
            'changed protection attributes')
    return flags


def projection(shared, basis, syms, prior):
    require(len(shared) == len(basis) == 517 and [(r.name, r.psr) for r in shared] == [(r.name, r.psr) for r in basis],
            'changed original sequence or interrupt mask')
    for group, narrow in ((shared, False), (basis, True)):
        require(group[32].name == group[35].name == VM and (group[32].args[1], group[35].args[1]) == (2, 3) and
                group[33].name == old.PROTECT and group[33].args == (span.VA+0x8804000, 0x74000, 0, 1) and
                sum(r.name == old.PROTECT for r in group) == 26, 'not the single early slide site')
        slide(group[34], narrow=narrow)
    for i, (r, q) in enumerate(zip(shared, basis, strict=True)):
        if r.name in (MARK, STOP):
            require(r.w0 == q.w0, 'wrong progress mark')
        if r.name in (VM, '_denali_return_save', old.RELEASE, old.ALLOC, old.REPLACE):
            count = 1 if r.name in (old.ALLOC, old.REPLACE) else 2
            require(r.args[:count] == q.args[:count], 'changed argument: '+r.name)
        if r.name == old.PROTECT:
            require(r.lr-syms['_arm_vm_init'] == q.lr-prior['_arm_vm_init'] and (i == 34 or r.args == q.args),
                    'different protection caller or arguments')


def samples(rows, symbols, *, overlap=False):
    """Each record is from the same drawing call, between the packet renderer and the VM return."""
    frames, last = [], []
    starts = [i for i, r in enumerate(rows) if r.name == READ]
    require(len(starts) == 14 and starts[0] >= 5 and starts[-1]+91 < len(rows) and
            sum(r.name == RGB for r in rows) == 14*90, 'not fourteen RGB readbacks')
    history = None
    for step, start in zip(pixels.photo.ORDER, starts, strict=True):
        mark, vm, query, glyph, wire, read = rows[start-5:start+1]
        require([r.name for r in rows[start-5:start+1]] == [MARK, VM, REPORT, DRAW, WIRE, READ] and
                mark.w0 == vm.args[1] == read.args[1] == step and read.args[0] == 0x3e800000 and
                query.lr == symbols[VM]+0x6c0 and glyph.args == (0x3e800000, 0, step, pixels.WHITE) and
                wire.args[:3] == (0x3e800000, step, 15) and wire.lr == symbols[VM]+0x51c and
                read.lr == symbols[VM]+0x530 and glyph.lr == symbols[VM]+0x3a8 and
                wire.frame == read.frame == glyph.frame, 'wrong renderer or call frame')
        group = rows[start+1:start+91]
        require(len(group) == 90 and all(t.name == RGB and t.w0 == (step << 8 | j) and t.lr == symbols[READ]+0x98 and
                t.frame == group[0].frame for j, t in enumerate(group)), 'wrong RGB source or order')
        ret = rows[start+91]
        require(ret.name == 'draw.return' and ret.frame == vm.frame and vm.lr == symbols[ret.name] and ret.w0 == 1 and
                mark.psr == 0x204 and all(r.psr == 0x3c4 for r in rows[start-4:start+92]), 'wrong observer return')
        slot = 50 if step >= 126 else step
        require(query.args == (slot, 7, 0 if step in (134, 135, 49) else 7, 180), 'other translation or table permissions')
        last = [color for r in group for color in r.args[1:]]
        packet = pixels.interval_centers(last) if overlap else pixels.centers(last)
        old_tiles = last[242:246]+last[260:268]
        require(history is None or history == old_tiles, 'old centers changed during interval')
        if overlap:
            require(any(v != pixels.WHITE for v in old_tiles[:4]) and any(v != pixels.CYAN for v in old_tiles[4:]),
                    'missing negative control')
        history = old_tiles
        require(packet['step'] == step and packet['phase_on_return'] == 11 and packet['phase'] == 15 and
                packet['result_u32'] == 0 and packet['init'] and packet['loaded'] and
                (packet['static'], packet['engineering']) == (2, 1), 'different visible outcome')
        frames.append(packet | {'query': list(query.args)})
    return frames, last


def compare(d, syms, mode):
    require(mode in (*MODES, 'pilot'), 'unknown control')
    aperture = (d/'banks.bin').read_bytes()
    overlap = mode != 'graphics'
    if mode == 'text':
        raw, detail = console.project(d/stream.PACKED, syms, aperture)
    else:
        raw = (d/'cpu.log').read_text()
        detail = {} if mode == 'pilot' else {'paint_calls': 0}
    pcs = re.findall(r' PC=([0-9a-f]{16}) ', raw)
    require(pcs and int(pcs[0], 16) == PHYSICAL and pcs.count(pcs[0]) == 1 and f'{span.ENTRY:016x}' not in pcs,
            'missing or mixed physical entry')
    rows, irq = records(raw, syms | {'entry': PHYSICAL})
    before = json.loads((release.WINDOW/'run.json').read_bytes())
    original = (release.WINDOW/'cpu.log').read_text()
    narrow, prior_irq = records(original, before['symbols'])
    require(attributes(raw, syms[old.PROTECT]) == attributes(original, before['symbols'][old.PROTECT]),
            'different APX, page XN or granule')
    screen = console.control(rows, mode)
    require(not irq and not prior_irq and rows[0].args[0] == 0x50808000 and rows[-1].name == STOP and rows[-1].w0 == 49
            and rows[-1].lr == syms[MARK]+0xa0 and not any(r.name in (*gop.HALT[:-1], 's49.return', '_kernel_list_tests',
            '_kernel_do_post') for r in rows), 'wrong handoff, IRQ, late path or stop')
    # Unlike the narrow control, all early statuses can now be drawn. Project only common stops.
    shared = [r for r in rows if r.name not in (WIRE, READ, RGB, DRAW, *CONSOLE)]
    basis = [r for r in narrow if r.name != DRAW]
    projection(shared, basis, syms, before['symbols'])
    steps = [9]+[r.w0 for r in shared if r.name == MARK]
    require(len(narrow) == 531 and len(steps) == 107 and
            [(r.args, r.lr, r.psr) for r in rows if r.name == DRAW] ==
            [((0x3e800000, 0, n, pixels.WHITE), syms[VM]+0x3a8, 0x3c4) for n in steps] and
            [(r.args[:3], r.lr, r.psr) for r in rows if r.name == WIRE] ==
            [((0x3e800000, n, 11 if n == 111 else 15), syms[VM]+0x51c, 0x3c4)
             for n in (111, 54, 59, *pixels.photo.ORDER)], 'different wide drawing sequence')
    tail = shared[[r.name for r in shared].index(REMOVE):]
    require([r.name for r in tail] == [k for k in tcg.order() if k != DRAW], 'changed interval')
    for key, (_, _, target) in layout.RETURNS.items():
        calls = [i for i, r in enumerate(tail) if r.name == target and r.lr == syms[key]]
        returns = [i for i, r in enumerate(tail) if r.name == key]
        require(len(calls) == 1 and (not returns if key == 's49.return' else len(returns) == 1 and
                calls[0] < returns[0] and tail[calls[0]].frame == tail[returns[0]].frame), 'wrong continuation: '+key)
    alloc, replace, deferred = (r for r in tail if r.name in (old.ALLOC, old.REPLACE, old.FREE))
    require(alloc.args[0] == replace.args[0] != 0 and alloc.frame == replace.frame and
            deferred.args[0] and deferred.args[1] == 0 and
            all(r.frame == alloc.frame for r in tail if r.name == old.PROTECT), 'stack handoff or protection frame')
    frames, last = samples(rows, syms, overlap=overlap)
    count = pixels.terminal(aperture, last, overlap=overlap)
    require(count == (94208 if overlap else 118784), 'incomplete terminal coverage')
    return {'filtered_records': len(rows)+detail.get('paint_calls', 0), 'shared_records_without_draw': len(shared),
            'console': mode, 'initialize_screen': screen, 'console_trace': detail, 'frames': frames,
            'complete_display': not overlap, 'protection_calls': 26, 'physmap_site_index': 34,
            'old_centers_bgrx': [hex(v) for v in last[242:246]+last[260:268]],
            'terminal_pixels': count, 'center_samples_per_frame': len(last), 'lock_return_pc_seen': True,
            's049_return_pc_seen': False, 'irq_or_psci_seen': False}


def review(d, ref):
    require(d.parent == WORK and d.name.startswith('ledger-wide-') and cal.private(d), 'not a private wide ledger')
    files = (*logs('text' if d.name.startswith('ledger-wide-text-') else 'graphics'), 'run.json')
    for name in files:
        p = d/name
        st = p.lstat()
        require(p.resolve(strict=True) == p and p.is_file() and st.st_uid == os.getuid() and st.st_nlink == 1 and
                st.st_mode & 0o777 == 0o600 and 0 < st.st_size < 12 << 20, 'wrong captured file')
    rec = json.loads((d/'run.json').read_bytes())
    pid = rec.pop('qemu_pid')
    mode = rec.get('console')
    if d == PILOT:
        require(sha(d/'run.json') == PILOT_RUN and mode is None, 'other pilot')
        mode = 'pilot'
    else:
        require(mode in MODES and d.name.startswith('ledger-wide-'+mode+'-'), 'wrong group')
    with tempfile.TemporaryDirectory(dir=WORK) as tmp:
        require(type(pid) is int and pid > 0 and pid != ref['qemu_pid'] and rec == stage(Path(tmp), ref, mode), 'other recipe')
    serial = (d/'serial.log').read_text()
    require(all(serial.count(s) == 1 for s in (SCREEN.VIDEO, 'window head=0xA878000', 'inputs validated; exiting boot services',
            'hand-off to the kernel', 'DARWINBOOT: command line: '+command_line(mode)+'\n',
            'ARM64 va=0xFFFFFFF007004000 pa=0x48004000 args=0x50808000 entry=0x4CB98488 owned=0x36000000')) and
            re.fullmatch(r'qemu-system-aarch64: terminating on signal 15 from pid [1-9][0-9]* \([^\n]*\)\n',
                         (d/'qemu.log').read_text()), 'other loader or host stop')
    result = {'normalized_efi': rec['files'], 'qemu_pid': pid, 'image': IMAGE, 'reference': release.WINDOW_PIN,
              'capture': {k: sha(d/k) for k in files}, 'entry_pa': hex(PHYSICAL), 'logical_aperture_pa': hex(wide.START),
              'logical_aperture_size': wide.SIZE, 'gop': [800, 600, 3200]} | compare(d, rec['symbols'], mode)
    return result


def verify(d, ref, *, replay):
    require(d != PILOT, 'the failed pilot is review-only')
    result = review(d, ref)
    raw = json.dumps(result, indent=2, sort_keys=True)+'\n'
    target = d/'verified.json'
    if replay:
        require(not target.is_symlink() and target.read_text() == raw, 'raw replay mismatch')
    else:
        with target.open('x') as f:
            f.write(raw)
    print('verified:', sha(target), flush=True)
    return result


if __name__ == '__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument('--capture', choices=MODES)
    action.add_argument('--replay', type=Path)
    opts = parser.parse_args()
    reference = qualify()
    ledger = create(reference, opts.capture) if opts.capture else opts.replay.absolute()
    verify(ledger, reference, replay=not opts.capture)
