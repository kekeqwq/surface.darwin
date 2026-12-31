"""Follow the S048 to S049 interval using PC filters only on the diskless narrow GOP sibling."""
import argparse
import json
import os
import re
import shutil
import struct
import tempfile
from pathlib import Path

import denali_counts_gop as gop
from denali_counts_bundle import GOP, GOP_PIN, SIM_PIN
from denali_counts_gop import (
    FINALIZE,
    LOCK,
    MARK,
    REMOVE,
    REPORT,
    STOP,
    VM,
    WORK,
    c2,
    cal,
    span,
    window,
)
from denali_counts_layout import segments
from denali_matching_tcg import records
from r0 import require, sha

DEST = WORK/window.PROFILE
MAP = DEST/'mach.development.map'
MAP_PIN = '4a148b931994ce20d407ca322d357cb65c7fcdd7076f15379b9a0fd3d81642fd'
IMAGE = WORK/(window.PROFILE+'-fileset/kernel.macho')
BOOT, MBUF, LOG = '_kernel_bootstrap_thread', '_mbuf_tag_init', '_kernel_debug_string_early'
ALLOC, REPLACE = '_cpu_stack_alloc', '_arm64_replace_bootstack'
PROTECT, RELEASE, FREE = '_arm_vm_page_granular_prot', '_ml_static_mfree', '_vm_page_free_list'
DRAW = '_denali_status_draw'
TAGS = tuple('_'+k+'_register_m_tag' for k in ('pktsched', 'ip6', 'ipfilter', 'encap', 'ipsec', 'dummynet', 'pf', 'cfil'))
EXTRA = (MBUF, *TAGS, LOG, ALLOC, REPLACE, PROTECT, RELEASE, FREE, '_kernel_list_tests', '_kernel_do_post')
# Narrow image only. Each entry is (owner, offset AFTER the call, callee).
RETURNS = {'s48.return': (BOOT, 0x3d4, MARK), 'mbuf.return': (BOOT, 0x3d8, MBUF),
           'log.return': (BOOT, 0x400, LOG), 'lock.return': (BOOT, 0x404, LOCK),
           's49.return': (BOOT, 0x40c, MARK), 'draw.return': (MARK, 0x6c, VM),
           'finalize.return': (LOCK, 0x20, FINALIZE), 'deferred.return': (LOCK, 0x30, FREE),
           'prefix.return': (FINALIZE, 0x3c, RELEASE), 'gap.join': (FINALIZE, 0x80, RELEASE),
           'prelink.return': (FINALIZE, 0xa0, PROTECT), 'plkdata.return': (FINALIZE, 0xc4, PROTECT),
           'alloc.return': (FINALIZE, 0xd4, ALLOC), 'stack.return': (FINALIZE, 0xdc, REPLACE),
           'bootdata.return': (FINALIZE, 0x104, RELEASE), 'dataconst.return': (FINALIZE, 0x12c, PROTECT)}
LOGS = ('cpu.log', 'serial.log', 'qemu.log', 'banks.bin')


def qualify():
    gop.qualify()
    require(cal.private(WORK) and cal.private(GOP) and sha(GOP/'verified.json') == GOP_PIN and sha(MAP) == MAP_PIN,
            'unexpected narrow baseline')
    prior = json.loads((GOP/'verified.json').read_bytes())
    require(prior['image'] == gop.IMAGE == sha(IMAGE) and all(sha(GOP/k) == v for k, v in prior['capture'].items()),
            'different image or control logs')
    return prior


def sites(syms):
    """Resolve each point from this kernel's nm, link map and relocated ARM64 calls."""
    require(set(syms) == set(c2.STAGES).union(gop.EXTRA, EXTRA) and sha(MAP) == MAP_PIN and sha(IMAGE) == gop.IMAGE,
            'other site set or binary')
    mapping = {}
    for a, n, k in re.findall(r'^0x([A-F0-9]+)\s+0x([A-F0-9]+)\s+\[ *\d+\] (\S+)$', MAP.read_text(errors='replace'), re.MULTILINE):
        if k in syms:
            require(k not in mapping, 'repeated symbol')
            mapping[k] = int(a, 16)+0x4648000, int(n, 16)
    require(all(k in mapping and mapping[k][0] == syms[k] for k in (*EXTRA, BOOT, MARK, LOCK, FINALIZE, VM, STOP)),
            'map drift')
    points = {}
    with IMAGE.open('rb') as blob:
        def check(owner, off, target, opcode=0x25):
            addr = syms[owner]+off
            require(0 <= off < mapping[owner][1] and not off % 4 and 0 <= addr-span.VA < 0x8804000, 'bad site')
            blob.seek(addr-span.VA)
            word, = struct.unpack('<I', blob.read(4))
            require(word >> 26 == opcode and addr+(((word & 0x3ffffff) ^ 0x2000000)-0x2000000)*4 == syms[target],
                    'different branch to '+target)
        for name, (owner, after, target) in RETURNS.items():
            check(owner, after-4, target)
            require(after < mapping[owner][1], 'return outside owner')
            points[name] = syms[owner]+after
        for i, k in enumerate(TAGS[:-1]):
            check(MBUF, 0xd8+4*i, k)
        check(MBUF, 0x108, TAGS[-1], 5)  # tail call to cfil
        check(MARK, 0x8c, STOP)
        blob.seek(syms[FINALIZE]+0x12c-span.VA)
        require(blob.read(16) == bytes.fromhex('9f3b03d5 1f8308d5 9f3b03d5 df3f03d5'), 'different final TLB sequence')
    require(len(set(points.values()) | set(syms.values())) == len(syms)+len(points), 'aliased site')
    return points


def stage(path, prior):
    require(cal.private(path) and not any(path.iterdir()), 'fresh private staging only')
    rec = gop.stage(path)
    require(rec | {'qemu_pid': prior['qemu_pid']} == json.loads((GOP/'run.json').read_bytes()) and
            rec['files'] == prior['files_normalized'], 'baseline recipe drift')
    orig = rec['symbols']
    symbols = c2.addresses(DEST/'mach.development.bcm2837', 0x4648000, (*gop.EXTRA, *EXTRA))
    require(all(symbols[k] == v for k, v in orig.items()), 'previous symbol moved')
    added = {k: v for k, v in symbols.items() if k not in orig} | sites(symbols)
    argv = rec['argv']
    i = argv.index('-dfilter')+1
    require(argv.count('-dfilter') == 1 and argv[i] == ','.join(f'{v:#x}+4' for v in (span.ENTRY, *orig.values())),
            'unexpected original filters')
    argv[i] += ''.join(f',{v:#x}+4' for v in added.values())
    return rec | {'symbols': orig | added}


def check_files(d, rec):
    esp = d/'synthetic/EFI'
    require(esp.resolve(strict=True) == esp and set(esp.parent.rglob('*')) == {esp, esp/'BOOT', esp/'UniXNU',
            esp/'UniXNU/Payloads', *(esp/name for name in rec['files'])}, 'unexpected staged EFI tree')
    for name, pin in rec['files'].items():
        f = esp/name
        st = f.lstat()
        require(f.resolve(strict=True) == f and f.is_file() and st.st_mode & 0o7777 == 0o400 and st.st_nlink == 1 and
                st.st_uid == os.getuid() and (span.digest(span.adt.normalized_adt(span.lease.checked(f, 16384)))
                if name.endswith('.adt') else sha(f)) == pin, 'guest input changed')


def create():
    require(os.geteuid() and shutil.disk_usage(WORK).free > 12 << 30, 'non-root and 12 GiB required')
    prior = qualify()
    out = Path(tempfile.mkdtemp(prefix='ledger-lockdown-', dir=WORK))
    print('ledger:', out, flush=True)
    with tempfile.TemporaryDirectory(dir=WORK) as folder:
        path = Path(folder)
        rec = stage(path, prior)
        rec['qemu_pid'] = gop.capture(path, rec)
        check_files(path, rec)
        require(not os.path.lexists(path/'anon.ram'), 'RAM file survived')
        for name in LOGS:
            (path/name).rename(out/name)
    with (out/'run.json').open('x') as f:
        json.dump(rec, f, indent=2)
        f.write('\n')
    return out


def ranges():
    """Distinguish the fileset-wide segments from the kernel's nested segments."""
    data = IMAGE.read_bytes()
    outer, inner = segments(data, 0, 12), segments(data, 0x198000, 2)
    first, total = outer['__DATA_CONST']
    low, length = inner['__DATA_CONST']
    # The fileset branch of arm_vm_init.c starts PLK_DATA_CONST AFTER the nested
    # __LASTDATA_CONST, not immediately after the nested __DATA_CONST.
    last, n = inner['__LASTDATA_CONST']
    require(first == low and low+length == last and 0 < n < total-length and not inner['__PLK_DATA_CONST'][1]
            and data[0x1f44ad:0x1f44be] == b'machine_lockdown\0', 'segment drift')
    return {'KLD': inner['__KLD'], 'KLDDATA': inner['__KLDDATA'], 'LINKEDIT': outer['__LINKEDIT'],
            'PRELINK_TEXT': outer['__PRELINK_TEXT'], 'PLK_DATA_CONST': (last+n, first+total-last-n),
            'BOOTDATA': inner['__BOOTDATA'], 'DATA_CONST': inner['__DATA_CONST']}


def interval(rows, syms, geometry):
    names = [r.name for r in rows]
    require(names.count(REMOVE) == 1 and all(names.count(k) == 1 for k in
            (MBUF, *TAGS, LOCK, FINALIZE, ALLOC, REPLACE, FREE, STOP)), 'nonunique late operation')
    trace = rows[names.index(REMOVE):]
    paint = [MARK, VM, REPORT, DRAW, 'draw.return']
    expected = [REMOVE, RELEASE, RELEASE, RELEASE, *paint, 's48.return', MBUF, *TAGS, 'mbuf.return', LOG, 'log.return',
                LOCK, FINALIZE, RELEASE, 'prefix.return', PROTECT, 'prelink.return', PROTECT, 'plkdata.return',
                ALLOC, 'alloc.return', REPLACE, 'stack.return', RELEASE, 'bootdata.return', PROTECT, 'dataconst.return',
                'finalize.return', FREE, 'deferred.return', 'lock.return', *paint, STOP]
    require([r.name for r in trace] == expected and 's49.return' not in names and 'gap.join' not in names and
            not set(names).intersection(('_kernel_list_tests', '_kernel_do_post', *gop.HALT[:-1])), 'wrong interval')
    require(all(r.psr == (0x3c4 if r.name in paint[1:] else 0x204) for r in trace), 'EL or DAIF changed')
    # LR identifies a compiled continuation; a separate actual PC is needed to prove it was reached.
    for name, (_, _, target) in RETURNS.items():
        if name == 'gap.join':
            continue
        hits = [i for i, r in enumerate(trace) if r.name == target and r.lr == syms[name]]
        require(len(hits) == (2 if name == 'draw.return' else 1), 'wrong call owner: '+name)
        if name != 's49.return':
            returns = [i for i, r in enumerate(trace) if r.name == name]
            require(len(returns) == len(hits) and all(a < b and trace[a].frame == trace[b].frame
                    for a, b in zip(hits, returns, strict=True)), 'other return frame: '+name)
    top = trace[0].frame
    require(all(r.frame == top for r in trace if r.name in (MARK, 's48.return', MBUF, TAGS[-1], 'mbuf.return',
            LOG, 'log.return', LOCK, 'lock.return')) and trace[0].lr == syms[BOOT]+0x3cc, 'mixed startup thread')
    reg = [r for r in trace if r.name in TAGS]
    require(all(r.lr == syms[MBUF]+0xdc+4*i and r.frame == reg[0].frame != top for i, r in enumerate(reg[:-1]))
            and reg[-1].lr == syms['mbuf.return'], 'wrong tag registration or tail call')
    require([r.args[0] for r in trace if r.name == LOG] == [span.VA+0x1f44ad], 'different log string')
    require([r.args[0] for r in trace if r.name == MARK] == [48, 49] and
            [r.w0 for r in trace if r.name == 'draw.return'] == [1, 1] and trace[-1].w0 == 49 and
            trace[-1].lr == syms[MARK]+0x90, 'marker not restored or stop changed')
    finalize, deferred = (r for r in trace if r.name in (FINALIZE, FREE))
    require(finalize.frame == deferred.frame != top and deferred.args[0] and deferred.args[1] == 0 and
            all(r.args[0] == finalize.args[0] for r in trace if r.name == VM), 'deferred list or boot args')
    stack = [r for r in trace if r.name in (ALLOC, REPLACE)]
    require(stack[0].args[0] == stack[1].args[0] != 0 and stack[0].frame == stack[1].frame != finalize.frame,
            'different CPU stack target')
    # These are requests at function entry, NOT evidence of how many physical pages were actually freed.
    blocks = [r for r in trace if r.name == RELEASE]
    protections = [r for r in trace if r.name == PROTECT]

    def region(row):
        return row.args[0]-span.VA, row.args[1]

    require(blocks[3].args[1] == 0 and [region(r) for r in (*blocks[:3], blocks[4])] ==
            [geometry[k] for k in ('KLD', 'KLDDATA', 'LINKEDIT', 'BOOTDATA')], 'unexpected release range')
    require([region(r) for r in protections] == [geometry[k] for k in ('PRELINK_TEXT', 'PLK_DATA_CONST', 'DATA_CONST')]
            and all(r.args[2:] == (0, 1) for r in protections) and
            all(r.frame == stack[0].frame for r in (*blocks[3:], *protections)), 'other protection ranges or frame')
    return {'events': expected, 'display_returns': [r.w0 for r in trace if r.name == 'draw.return'],
            'tag_registrations': len(reg), 'prefix_bytes_requested': blocks[3].args[1],
            'regions_offset_size': {k: [hex(a), hex(n)] for k, (a, n) in geometry.items()},
            's48_return_pc_seen': True, 'lock_return_pc_seen': True, 's49_return_pc_seen': False}


def verify(d, *, replay):
    require(d.parent == WORK and d.name.startswith('ledger-lockdown-') and cal.private(d), 'not a private trace')
    files = (*LOGS, 'run.json')
    require(all((d/k).resolve(strict=True) == d/k and (d/k).is_file() and (d/k).stat().st_uid == os.getuid() and
            (d/k).stat().st_nlink == 1 and (d/k).stat().st_mode & 0o777 == 0o600 and 0 < (d/k).stat().st_size < 12 << 20
            for k in files), 'invalid logs')
    prior = qualify()
    rec = json.loads((d/'run.json').read_bytes())
    pid = rec.pop('qemu_pid')
    with tempfile.TemporaryDirectory(dir=WORK) as folder:
        require(type(pid) is int and pid > 0 and pid != prior['qemu_pid'] and rec == stage(Path(folder), prior),
                'not a new run of the filtered baseline')
    require(sha(d/'serial.log') == prior['capture']['serial.log'] and
            re.fullmatch(r'qemu-system-aarch64: terminating on signal 15 from pid [1-9][0-9]* \([^\n]*\)\n',
                         (d/'qemu.log').read_text()), 'other serial or host termination')
    rows, irq = records((d/'cpu.log').read_text(), rec['symbols'])
    reference = json.loads((GOP/'run.json').read_bytes())
    before, old_irq = records((GOP/'cpu.log').read_text(), reference['symbols'])
    project = [r for r in rows if r.name == 'entry' or r.name in reference['symbols']]
    require(not irq and not old_irq and len(project) == prior['filtered_records'] == 250 and
            [(r.name, r.psr) for r in project] == [(r.name, r.psr) for r in before], 'prior checkpoints or IRQ drift')
    control = window.tcg.WORK/'ledger-xmoa9plt/verified.json'
    require(sha(control) == SIM_PIN, 'other simulated marker control')
    marks = [v for v in json.loads(control.read_bytes())['appended']['path'] if type(v) is int]
    queries = gop.check_rows([(r.name, list(r.args), r.psr) for r in project], marks)
    pixels = gop.pixels((d/'banks.bin').read_bytes())
    require(pixels == prior['verified_pixels'] and sha(d/'banks.bin') == prior['capture']['banks.bin'] and
            queries == prior['queries'] and len(rows) == 471, 'GOP or checkpoint drift')
    result = {'image': gop.IMAGE, 'qemu_pid': pid, 'baseline_sha256': GOP_PIN, 'normalized_efi': rec['files'],
              'filtered_records': len(rows), 'retained_records': len(project), 'queries': queries,
              'verified_pixels': pixels, 'interval': interval(rows, rec['symbols'], ranges()),
              'capture': {k: sha(d/k) for k in files}}
    out = d/'verified.json'
    data = json.dumps(result, indent=2, sort_keys=True)+'\n'
    if replay:
        require(not out.is_symlink() and out.read_text() == data, 'raw lockdown replay mismatch')
    else:
        with out.open('x') as f:
            f.write(data)
    print('verified:', sha(out))
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    args = parser.add_mutually_exclusive_group(required=True)
    args.add_argument('--capture', action='store_true')
    args.add_argument('--replay', type=Path)
    options = parser.parse_args()
    os.umask(0o077)
    require(os.geteuid() and shutil.disk_usage(WORK).free > 12 << 30, 'non-root and free space required')
    verify(create() if options.capture else options.replay.absolute(), replay=not options.capture)
