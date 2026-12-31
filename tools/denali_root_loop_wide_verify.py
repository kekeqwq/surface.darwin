"""Validate two console traces against RAM, the narrow trace and independent final screens."""
import json
import os
import re
import sys
import tempfile
from pathlib import Path

import denali_interval_console as console
import denali_interval_wide_tcg as old_wide
import denali_root_loop_console as painter
import denali_root_loop_pixels as pixels
import denali_root_loop_verify as narrow
import denali_root_loop_wide_tcg as wide
from denali_interval_tcg import DRAW, MARK, REPORT
from denali_protection_evidence import record
from denali_root_loop_wide_tcg import (
    EXTRA,
    HALT,
    KEY,
    MENU,
    READ,
    RGB,
    STOP,
    VM,
    WIRE,
    WORK,
    cal,
    old,
    screen,
    span,
    stream,
    t,
)
from r0 import require, sha
from sources import ROOT

PINS = {'graphics': ('ledger-console-graphics-modr_qmq', 'ecead84ef9d819056d697d97c159d33d4b9ccc3a1d9db92ec643d2da67347e17',
                     'ledger-frame-graphics-ghbknn__', '560366d96c93c11f8496c5c0a76ef2c018b26c0542d2bd629a0d586c5ad117a1'),
        'text': ('ledger-console-text-2mr_s3b2', '9c79493ff0644945f9c0c84a91365b276d0da14a280308c0d25b15eb75ac192b',
                 'ledger-frame-text-_cncju22', 'f40ba893b50414ff74b0ad69b6273b9c0087d607862c05b78a7f9b42a5bad1fd')}
EVIDENCE = ROOT/'evidence/denali-root-loop-wide-tcg.json'
CONTROL = 'b28c4d9443c614f9f3828805d06667e30686ea609460738c77b3a9031c2fa45c'
ORDER = narrow.ORDER
FRAMES = {'graphics': '0e7aa37abd52d4560e3d412cd29983fa9fbb07a2807bb9eb7af231d88f7cce99',
          'text': 'bac160b7e5c29588f179d2ad86bafab1e83eacfde5cc38198219a06b755fe77d'}


def frames(rows, syms, snapshots):
    starts = [i for i, row in enumerate(rows) if row.name == READ]
    require(len(starts) == len(ORDER) == 18 and starts[0] >= 5 and starts[-1]+94 < len(rows) and
            sum(r.name == RGB for r in rows) == 18*93, 'incomplete readback')
    result, last = [], []
    for step, start in zip(ORDER, starts, strict=True):
        mark, vm, query, glyph, wire, read = rows[start-5:start+1]
        require([r.name for r in rows[start-5:start+1]] == [MARK, VM, REPORT, DRAW, WIRE, READ] and
                mark.w0 == vm.args[1] == read.args[1] == step and read.args[0] == 0x3e800000 and
                query.lr == syms[VM]+0x6c0 and glyph.args == (0x3e800000, 0, step, pixels.WHITE) and
                wire.args[:3] == (0x3e800000, step, 15) and wire.lr == syms[VM]+0x51c and
                read.lr == syms[VM]+0x530 and glyph.lr == syms[VM]+0x3a8 and
                wire.frame == read.frame == glyph.frame, 'other renderer')
        group = rows[start+1:start+94]
        require(len(group) == 93 and all(r.name == RGB and r.w0 == (step << 8 | j) and
                r.lr == syms[READ]+0x9c and r.frame == group[0].frame for j, r in enumerate(group)), 'sample order')
        ret = rows[start+94]
        require(ret.name == 'draw.return' and ret.frame == vm.frame and vm.lr == syms[ret.name] and
                ret.w0 == 1 and mark.psr == 0x204 and all(r.psr == 0x3c4 for r in rows[start-4:start+95]),
                'wrong observer return')
        require(query.args == (50 if step >= 126 else step, 7, 0 if step in (134, 135, 49, 136, 137, 138, 140) else 7, 180),
                'different aperture or attributes')
        last = [c for r in group for c in r.args[1:]]
        rec = pixels.centers(last, observed=snapshots)
        require(rec['step'] == step and rec['phase_on_return'] == 11 and rec['phase'] == 15 and
                rec['result_u32'] == 0 and rec['init'] and rec['loaded'] and
                (rec['static'], rec['engineering']) == (2, 1), 'unexpected packet')
        result.append({'stage': rec['label'], 'words': [f'{v:08x}' for v in rec['words']], 'query': list(query.args),
                       'green_126_to_135': rec['green_centers_126_to_135'], 'green_136_to_137': rec['green_centers_136_to_137'],
                       'white_s049': rec['s049_center']})
    return result, last


def projection(rows, syms, ref, prior):
    # Compare the entire common 592-record path, including all 18 interval labels.
    common = [r for r in rows if r.name not in EXTRA.union(console.CONSOLE) and (r.name != DRAW or r.args[2] in ORDER)]
    require(len(common) == len(ref) == 592 and [(r.name, r.psr) for r in common] == [(r.name, r.psr) for r in ref] and
            sum(r.name == old.PROTECT for r in common) == 26, 'other startup path or mask')
    low, high = old_wide.slide_bounds()
    for trace, lr in ((common, 0x4b8c5a8), (ref, 0x4b8bbcc)):
        start, extent, offset, xn = trace[34].args
        require(trace[34].name == old.PROTECT and trace[34].lr == span.VA+lr and
                trace[34].psr == 0x3c4 and extent == old_wide.SLACK and xn == 1 and
                start-offset == span.VA+old_wide.TOP_OFFSET and low <= offset <= high and
                offset % old_wide.TWIG == 0, 'unexpected physmap offset or caller')
    # The narrow guest declines the first 92 renders. The logical 2880-wide guest paints all of them.
    require([r.w0 for r in common if r.name == 'draw.return'] == [1]*110 and
            [r.w0 for r in ref if r.name == 'draw.return'] == [0]*92+[1]*18, 'wrong per-width return sequence')
    for i, (r, q) in enumerate(zip(common, ref, strict=True)):
        if r.name in (MARK, STOP, 'list.return', 'post.return', 'run.return'):
            require(r.w0 == q.w0, 'wrong status or return')
        if r.name in (VM, '_denali_return_save', old.RELEASE, old.ALLOC, old.REPLACE, t.XLIST, t.parent.XRUN):
            n = 1 if r.name in (old.ALLOC, old.REPLACE) else 2
            require(r.args[:n] == q.args[:n], 'different args '+r.name)
        if r.name == old.PROTECT:
            require(r.lr-syms['_arm_vm_init'] == q.lr-prior['_arm_vm_init'] and (i == 34 or r.args == q.args),
                    'other protection caller or target')
    for k, (_, _, target) in (t.RETURNS | t.LATE).items():
        calls = [i for i, r in enumerate(common) if r.name == target and r.lr == syms[k]]
        returns = [i for i, r in enumerate(common) if r.name == k]
        require(len(calls) == 1 and (not returns if k in ('root.return', 'pe.return') else len(returns) == 1 and
                calls[0] < returns[0] and common[calls[0]].frame == common[returns[0]].frame), 'continuation drift '+k)
    narrow.loop(common, syms, wide=True)
    steps = [9]+[r.w0 for r in common if r.name == MARK]
    require(len(steps) == 111 and [(r.args, r.lr, r.psr) for r in rows if r.name == DRAW] ==
            [((0x3e800000, 0, n, pixels.WHITE), syms[VM]+0x3a8, 0x3c4) for n in steps] and
            [(r.args[:3], r.lr, r.psr) for r in rows if r.name == WIRE] ==
            [((0x3e800000, n, 11 if n == 111 else 15), syms[VM]+0x51c, 0x3c4)
             for n in (111, 54, 59, *ORDER)], 'wrong drawing sequence')


def compare(d, syms, mode):
    aperture = (d/'banks.bin').read_bytes()
    if mode == 'text':
        raw, observed, detail = painter.project(d/stream.PACKED, syms)
    else:
        raw, observed, detail = (d/'cpu.log').read_text(), None, {'paint_calls': 0}
    pcs = re.findall(r' PC=([0-9a-f]{16}) ', raw)
    require(pcs and int(pcs[0], 16) == wide.wide.PHYSICAL and pcs.count(pcs[0]) == 1 and f'{span.ENTRY:016x}' not in pcs,
            'missing or mixed physical entry')
    rows, irq = old.records(raw, syms | {'entry': wide.wide.PHYSICAL})
    require(not irq and len(rows) == 2401 and rows[0].args[0] == 0x50808000 and rows[-1].name == STOP and
            rows[-1].w0 == 140 and rows[-1].lr == syms[MARK]+0xa4 and rows[-1].frame == rows[-2].frame and
            all(r.name not in HALT for r in rows[:-1]), 'wrong handoff, halt or continuation')
    events = [(i, r) for i, r in enumerate(rows) if r.name in console.CONSOLE]
    require([(i, r.name) for i, r in events] == [(41, console.CREATE), (42, console.INIT), (202, console.INIT)] and
            [r.lr-span.VA for _, r in events] == [0x5295ff8, 0x51ef7ec if mode == 'graphics' else 0x51ef7c8, 0x5264c50]
            and rows[41].psr == rows[42].psr == 0x3c4 and rows[202].psr == 0x204 and rows[42].args[0] and
            rows[42].args[1] == (1 if mode == 'graphics' else 2) and rows[202].args[:2] == (0, 4), 'console path')
    require(sha(narrow.EVIDENCE) == CONTROL and all(sha(narrow.FIRST/k) == h for k, h in
            json.loads(narrow.EVIDENCE.read_bytes())['narrow']['capture'].items()), 'changed narrow reference')
    prior = json.loads((narrow.FIRST/'run.json').read_bytes())['symbols']
    basis = (narrow.FIRST/'cpu.log').read_text()
    ref, interrupts = old.records(basis, prior)
    require(not interrupts and old_wide.attributes(raw, syms[old.PROTECT]) ==
            old_wide.attributes(basis, prior[old.PROTECT]), 'different APX, XN or granule')
    projection(rows, syms, ref, prior)
    readings, last = frames(rows, syms, observed)
    comparison = pixels.terminal(aperture, last, observed=observed)
    require(comparison['compared'] == 121856 and comparison['changed'] == (6736 if mode == 'text' else 0),
            'incomplete terminal comparison')
    return {'records_without_character_paints': len(rows), 'screen_mode_and_acquire': [rows[42].args[1], 4],
            'console_trace': detail, 'frames': readings, 'terminal': comparison,
            'status_draws': 111, 'progress_samples_per_frame': len(last), 's137_marker_return': True,
            's138_marker_return': True, 's140_marker_return': False, 'factory_non_null': True,
            'zalloc_return': True, 'root_registration_or_irq_or_psci_in_filtered_trace': False}


def review(mode):
    name, pin, pilot, frame = PINS[mode]
    d = WORK/name
    require(cal.private(d) and cal.private(WORK/pilot) and sha(d/'run.json') == pin and
            sha(d/'banks.bin') == sha(WORK/pilot/'banks.bin') == frame, 'wrong launch or different terminal pixels')
    require(sha(WORK/pilot/'run.json') == FRAMES[mode], 'changed independent launch')
    first = json.loads((WORK/pilot/'run.json').read_bytes())
    with tempfile.TemporaryDirectory(dir=WORK) as tmp:
        other = first.pop('qemu_pid')
        require(first == wide.stage(Path(tmp), mode, trace_console=False), 'unexpected independent capture')
    files = (*old_wide.logs(mode), 'run.json')
    for key in files:
        p = d/key
        st = p.lstat()
        require(p.resolve(strict=True) == p and p.is_file() and st.st_uid == os.getuid() and st.st_nlink == 1 and
                st.st_mode & 0o777 == 0o600 and 0 < st.st_size < stream.MAX_FILE, 'wrong capture')
    rec = json.loads((d/'run.json').read_bytes())
    pid = rec.pop('qemu_pid')
    with tempfile.TemporaryDirectory(dir=WORK) as tmp:
        require(type(pid) is int and pid > 0 and other != pid and rec == wide.stage(Path(tmp), mode, trace_console=True),
                'other QEMU recipe')
    serial = (d/'serial.log').read_text()
    require(all(serial.count(s) == 1 for s in (screen.VIDEO, 'window head=0xA878000', 'inputs validated; exiting boot services',
            'hand-off to the kernel', 'DARWINBOOT: command line: '+wide.command_line(mode)+'\n',
            'ARM64 va=0xFFFFFFF007004000 pa=0x48004000 args=0x50808000 entry=0x4CB98488 owned=0x36000000')) and
            re.fullmatch(r'qemu-system-aarch64: terminating on signal 15 from pid [1-9][0-9]* \([^\n]*\)\n',
                         (d/'qemu.log').read_text()), 'other loader or host stop')
    return pid, rec, {'capture': {k: sha(d/k) for k in files}, 'independent_ram_sha256': frame,
                      'menu': rec['files'][MENU]} | compare(d, rec['symbols'], mode)


def verify():
    wide.qualify()
    a, b = [review(mode) for mode in wide.MODES]
    require(a[0] != b[0] and a[1]['files'] | {MENU: b[1]['files'][MENU]} == b[1]['files'] and
            a[1]['files'][KEY] == b[1]['files'][KEY] == wide.IMAGE and a[1]['symbols'] == b[1]['symbols'] and
            a[1]['argv'] == b[1]['argv'] and a[2]['menu'] != b[2]['menu'] and
            all(x['words'] == y['words'] and x['query'] == y['query'] for x, y in
                zip(a[2]['frames'], b[2]['frames'], strict=True)), 'inconsistent console experiments')
    return {'scope': 'Diskless TCG. Console-traced guests supply the PCs. Separate runs without character traces supply final RAM hashes.',
            'gop': [800, 600, 3200], 'logical_window': [2880, 64, 11520], 'image': wide.IMAGE,
            'narrow_sha256': CONTROL, 'common_records': 592, 'protection_calls': 26,
            'graphics': a[2], 'text': b[2], 'field_execution': False, 'install_ready': False}


if __name__ == '__main__':
    os.umask(0o077)
    require(len(sys.argv) == 1, 'fixed local ledgers only')
    record(EVIDENCE, verify())
