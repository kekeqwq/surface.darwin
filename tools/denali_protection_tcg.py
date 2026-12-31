"""Diskless checks for the two post-S130 diagnostic builds. No host disks in guests."""
import hashlib
import json
import os
import re
import shutil
import struct
import sys
import tempfile
from pathlib import Path

import denali_interval_tcg as tcg
import denali_protection as build
from denali_interval_tcg import (
    ALLOC, BOOT, DRAW, FINALIZE, FREE, KEY, LOCK, LOG, MARK, MBUF, PAINT, PROFILE, PROTECT, RELEASE,
    REMOVE, REPLACE, REPORT, STEPS, STOP, TAGS, VM, cal, early, early_trace, first_cpu, gop, layout, old,
    pins, pixels, records, span,
)
from r0 import require, sha
from sources import ROOT

FIELDS = tuple(ROOT/'build'/('protection-field-'+s) for s in ('r1amovsx', '0g6nmpz2'))
WINDOWS = tuple(ROOT/'build'/('protection-window-'+s) for s in ('hytdimv3', 'eul0aoyj'))
FIELD, WINDOW = FIELDS[0], WINDOWS[0]
LOGS = {FIELD: tcg.LOGS[tcg.FIELD], WINDOW: tcg.LOGS[tcg.WINDOW]}
IMAGE = 'ef7159edb3d07ae613bf88142f62f5935fdeb39c8e521a8e0f8b25cfc6ab6b2f'
WIN_IMAGE = '91b01f388c9c7490aae75bb47171971648ef7836560a79454232a617bec999ef'
BODY = '0f7bacf13bfa31a469c31d5ea3dcf785568c24d29a9d79c1d1bad7c455425489'
CHANGED = {'s131.return': 0xb8, 'plkdata.return': 0xdc, 's132.return': 0xe4,
           'alloc.return': 0xf4, 'stack.return': 0xfc}
RETURNS = {k: (owner, CHANGED.get(k, off), target) for k, (owner, off, target) in layout.RETURNS.items()}


def stage(d, work):
    narrow = work == WINDOW
    require(work in LOGS, 'unknown protection guest')
    rec = tcg.stage(d, build.PARENTS[narrow])
    target = d/'synthetic/EFI'/KEY
    image = layout.fileset(work)
    require(sha(image) == (WIN_IMAGE if narrow else IMAGE), 'unqualified image')
    target.unlink()
    shutil.copyfile(image, target)
    target.chmod(0o400)
    rec['files'][KEY] = sha(target)
    require(rec['files'][KEY] == sha(image), 'different staged kernel')
    if narrow:
        syms = rec['symbols']
        pos = rec['argv'].index('-dfilter')+1
        filt = rec['argv'][pos].split(',')
        original = filt.copy()
        for key, off in CHANGED.items():
            before = f'{syms[key]:#x}+4'
            require(original.count(before) == 1, 'different PC filter')
            syms[key] = syms[FINALIZE]+off
            filt[original.index(before)] = f'{syms[key]:#x}+4'
        require(len(set(filt)) == len(filt) and len(set(syms.values())) == len(syms), 'aliased PC')
        rec['argv'][pos] = ','.join(filt)
    return rec


def create(work):
    require(work in LOGS and os.geteuid() and shutil.disk_usage(work).free > 12 << 30, 'non-root and free space')
    ledger = Path(tempfile.mkdtemp(prefix='ledger-protection-', dir=work))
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


def order():
    def sample(step):
        return [*PAINT, f's{step}.return']
    return [REMOVE, RELEASE, RELEASE, RELEASE, *sample(48), *sample(126), MBUF, *TAGS, 'mbuf.return',
            *sample(127), LOG, 'log.return', *sample(128), LOCK, FINALIZE, *sample(129), RELEASE, 'prefix.return',
            *sample(130), PROTECT, 'prelink.return', *sample(131), PROTECT, 'plkdata.return', *sample(132),
            ALLOC, 'alloc.return', REPLACE, 'stack.return', RELEASE, 'bootdata.return', *sample(133), PROTECT, 'dataconst.return',
            'finalize.return', *sample(134), FREE, 'deferred.return', *sample(135), 'lock.return', *PAINT, STOP]


def interval(rows, syms, geometry):
    names = [r.name for r in rows]
    require(names.count(REMOVE) == 1 and 's49.return' not in names and
            not set(names).intersection(('_kernel_list_tests', '_kernel_do_post', *gop.HALT[:-1])), 'late execution')
    tail = rows[names.index(REMOVE):]
    require([r.name for r in tail] == order(), 'unexpected interval sequence')
    require(all(r.psr == (0x3c4 if r.name in PAINT[1:] else 0x204) for r in tail), 'mask drift')
    for key, (_, _, target) in (RETURNS | {'draw.return': (MARK, 0x74, VM)}).items():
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
    require(sha(tcg.PREVIOUS/'verified.json') == tcg.PREVIOUS_PIN, 'other narrow baseline')
    ref = json.loads((tcg.PREVIOUS/'verified.json').read_bytes())
    require(all(sha(tcg.PREVIOUS/k) == v for k, v in ref['capture'].items()), 'other baseline logs')
    before, irq = records((tcg.PREVIOUS/'cpu.log').read_text(), json.loads((tcg.PREVIOUS/'run.json').read_bytes())['symbols'])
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
            'verified_pixels': pixels((d/'banks.bin').read_bytes()), 'reference': tcg.PREVIOUS_PIN}


def verify(d, *, replay):
    work = d.parent
    require(work in LOGS and d.name.startswith('ledger-protection-') and cal.private(d), 'not an interval capture')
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


NATIVE = ('d3804ddf61f800d572f08a1c6f3beb277852ae603695cda73f6d33a981157d3e',
          'f3c2584bdcb1ff7aae331c2b73cf6d454df405fd8f4c104d5e67ef4ffc01cae7')
MEMBERS = ('371f7f90eb62dc963839ddaced03726086e602c24f5c72789adb0dd739d70f54',
           '9fcae95f90aa56d3923b49cd4a4c0f2a1dd525470fe1afa0eb6f577cdb9227ef')
OBJECT = '3e74e2196bf8b287668748dbd04123906b6c64974b902f0168d1b889a45e9766'
CHECKS = tuple((off, n, BODY if (off, n, h) == pins.BODIES[FINALIZE] else h) for off, n, h in pins.CHECKS)


def addresses(work):
    return [line for line in (work/PROFILE/'mach.development.map').read_bytes().splitlines() if line.startswith(b'0x')]


def compare_code(old_data, data, mapped):
    start = mapped[FINALIZE][0]+0x4648000
    text, n = layout.segments(old_data, 0x198000, 2)['__TEXT_EXEC']
    require(text < start < start+0xfc < text+n and old_data[text:start+0xb0] == data[text:start+0xb0]
            and old_data[start+0xfc:text+n] == data[start+0xfc:text+n], 'other executable change')
    for k, (owner, off, target) in RETURNS.items():
        if owner == FINALIZE:
            pos = start+off
            layout.branch(data, pos-4, mapped[target][0]+0x4648000)
            if target == MARK:
                step = int(k[1:4])
                require(struct.unpack_from('<I', data, pos-8)[0] == 0x52800000 | step << 5, 'wrong stage argument')
    # Preserve the PLK address/size loads, protection flags and direct stack-pair handoff.
    require(data[start+0xb8:start+0xd8] == old_data[start+0xb0:start+0xd0] and
            data[start+0xe4:start+0xf0] == old_data[start+0xdc:start+0xe8] and
            data[start+0xf4:start+0xf8] == bytes.fromhex('e00313aa') and
            (start+0xb0)//4096 == (start+0xfc)//4096, 'moved ADRP page or different arguments')
    return {k: hex(start+v) for k, v in CHANGED.items()}


def qualify():
    build.verify_live()
    layout.verify()
    result = {}
    for i, pair in enumerate((FIELDS, WINDOWS)):
        parent = build.PARENTS[i]
        before = parent/PROFILE
        rows = (before/'link.filelist').read_text().splitlines()
        expected = build.source(build.src.source('arm_vm_init', bool(i)))
        prior = addresses(parent)
        mapped = layout.symbols(parent, {FINALIZE, MARK, PROTECT, ALLOC, REPLACE, RELEASE})
        for work in pair:
            dest = work/PROFILE
            image = layout.fileset(work)
            report = json.loads(image.with_name('verified.json').read_bytes())
            require(cal.private(work) and sha(image) == report['sha256'] == (WIN_IMAGE if i else IMAGE) and
                    sha(dest/'mach.development.bcm2837') == report['native_sha256'] == NATIVE[i] and
                    sha(image.with_name('kernel.macho.trustcache')) == report['trust_sha256'] == layout.STOCK and
                    report['entry'] == '0xfffffff00bb97488' and report['members'] == 80 and report['text_delta'] == 0x4648000
                    and report['bytes'] == 0x8804000 and report['missing'] == report['stubbed'] == report['branches'] == 0,
                    'other images or closure')
            paths = (dest/'link.filelist').read_text().splitlines()
            require((dest/'arm_vm_init.c').read_text() == expected and sha(dest/'arm_vm_init.o') == OBJECT and
                    paths == [str(dest/'arm_vm_init.o') if p == str(before/'arm_vm_init.o') else p for p in rows] and
                    build.members(paths) == MEMBERS[i] and addresses(work) == prior, 'object or map drift')
        a, b = [layout.fileset(w).read_bytes() for w in (parent, pair[0])]
        require(all(layout.segments(a, p, k) == layout.segments(b, p, k) for p, k in ((0, 12), (0x198000, 2))),
                'relocated VM sections')
        result['window' if i else 'field'] = {'map_rows': len(prior), 'member_digest': MEMBERS[i],
                                             'return_offsets': compare_code(a, b, mapped)}
    return result


if __name__ == '__main__':
    os.umask(0o077)
    require(len(sys.argv) == 1, 'no arguments')
    qualify()
    for item in LOGS:
        verify(create(item), replay=False)
