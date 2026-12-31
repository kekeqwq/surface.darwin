"""Verify linked return points, first-S137 pixels, the separate WFE trace and original POST result."""
import json
import os
import re
import struct
import sys
import tempfile
from pathlib import Path

import denali_prematch_control as control
import denali_prematch_post as post
import denali_prematch_tcg as tcg
import denali_protection_bundle as reference
from denali_method_live import font
from denali_prematch_tcg import (
    FIELD,
    KEY,
    LATE,
    LIST,
    LOG,
    MARK,
    PE,
    POST,
    RETURNS,
    STOP,
    VM,
    WINDOW,
    XLIST,
    XRUN,
    ZALLOC,
    cal,
    layout,
    old,
    span,
)
from denali_protection_evidence import record
from denali_protection_tcg import (
    DRAW,
    FINALIZE,
    PAINT,
    PROTECT,
    RELEASE,
    REMOVE,
    REPORT,
    records,
)
from r0 import require, sha
from sources import ROOT

EARLY = FIELD/'ledger-prematch-2w7w5sbg'
FIRST = post.BASELINE
SECOND = WINDOW/'ledger-post-rhsqqjrs'
PINS = {EARLY: '943e05b600c4d321a4c6ceefa63ee06e96cb4dfb0fc1449163cb376be8182947',
        FIRST: post.PIN, SECOND: 'ef1637b5bb050b31283341dc949a55ed4d180f0fb35558c974392ececd66ce97'}
CONTROLS = ROOT/'build/prematch-control-wuupseb6'
CONTROL_PIN = 'df23d3a075ccfdb4b6c1afd4b530df59653aac331a130b024681994f40351d7b'
EVIDENCE = ROOT/'evidence/denali-prematch-tcg.json'
SUFFIX = ['s49.return', LIST, XLIST, 'list.return', POST, XRUN, 'run.return', 'post.return', LOG, 'postlog.return',
          LOG, 'pelog.return', *PAINT, 's136.return', PE, ZALLOC, 'zalloc.return', *PAINT, STOP]


def pixels(raw):
    require(len(raw) == 64*3200, 'incomplete frame')
    table = {v: k for k, v in font().items()}
    cells = (struct.pack('<I', 0xff20e040)*12+struct.pack('<I', 0xff000000)*4)*12
    white = (b'\xff'*128+bytes(128))*3+b'\xff'*128
    for y in range(32):
        for i, ch in enumerate('S137'):
            bits = table[ch][(y-2)//4] if 2 <= y < 30 else 0
            expected = tuple(0xffffffff if x < 20 and bits & (16 >> (x//4)) else 0xff000000 for x in range(24))
            require(struct.unpack_from('<24I', raw, y*3200+96*i) == expected, 'wrong terminal glyph')
        # Four white milestones, S136/137 in the last half-slot, and all ten earlier green cells.
        base = (y+32)*3200
        require(raw[base+384*4:base+800*4] == white+cells, 'wrong lower milestones, guard or progress')
    return 32*(96+416)


def reference_rows():
    d = reference.WINDOW
    require(sha(d/'verified.json') == reference.WINDOW_PIN and
            all(sha(d/k) == v for k, v in json.loads((d/'verified.json').read_bytes())['capture'].items()),
            'other baseline')
    syms = json.loads((d/'run.json').read_bytes())['symbols']
    rows, irq = records((d/'cpu.log').read_text(), syms)
    require(not irq and len(rows) == 531 and rows[-1].name == STOP and rows[-1].w0 == 49, 'reference stop')
    reference.tcg.interval(rows, syms, old.ranges())
    return rows[:-1]


def checkpoints(rows, syms, prefix):
    require(len(rows) == 557 and [(v.name, v.psr) for v in rows[:530]] == [(v.name, v.psr) for v in prefix]
            and [v.name for v in rows[530:]] == SUFFIX and rows[423].name == REMOVE,
            'changed prelude or continuation')
    for a, b in zip(prefix[423:], rows[423:530], strict=True):
        if a.name in (PROTECT, REPORT, DRAW):
            require(a.args == b.args, 'other protection range or display parameters')
        if a.name in (VM, RELEASE):
            require(a.args[:2] == b.args[:2], 'other KVA argument')
    tail = rows[423:]
    require(all(v.psr == (0x3c4 if v.name in PAINT[1:] else 0x204) for v in tail), 'interrupt mask changed')
    returns = RETURNS | LATE | {'draw.return': (MARK, 0x74, VM)}
    for k, (_, _, target) in returns.items():
        callers = [i for i, r in enumerate(tail) if r.name == target and r.lr == syms[k]]
        after = [i for i, r in enumerate(tail) if r.name == k]
        require(len(callers) == (14 if k == 'draw.return' else 1), 'other return address '+k)
        if k in ('pe.return', 's137.return'):
            require(not after, 'late continuation')
        else:
            require(len(callers) == len(after) and all(i < j and tail[i].frame == tail[j].frame
                    for i, j in zip(callers, after, strict=True)), 'different caller frame '+k)
    bootargs = next(v.args[0] for v in tail if v.name == FINALIZE)
    require([v.w0 for v in tail if v.name == MARK] == list(tcg.build.ORDER[2:]), 'other stage order')
    for i, v in enumerate(tail):
        if v.name != MARK:
            continue
        step = v.w0
        require([q.name for q in tail[i:i+5]] == list(PAINT), 'partial paint')
        vm, report, draw, done = tail[i+1:i+5]
        require(v.lr == syms[f's{step}.return'] and vm.args[:2] == (bootargs, step) and done.w0 == 1 and
                report.args == (50 if step >= 126 else step, 7, 0 if step in (134, 135, 49, 136, 137) else 7, 50)
                and draw.args == (0x3e800000, 800, 0, step), 'wrong tile or marker arguments')
    boot = tail[0].frame
    require(all(rows[i].frame == boot for i in (525, 530, 531, 532, 533, 534, 537, 538, 539, 540, 541, 542, 547, 548))
            and rows[549].frame == rows[550].frame == rows[551].frame != boot, 'different boot or PE frame')
    require(rows[532].args[:2] == rows[535].args[:2] and rows[532].args[0] and rows[532].args[1] == 28 and
            rows[532].lr == syms['list.return'] and (rows[533].w0, rows[536].w0, rows[537].w0) == (5, 0, 0),
            'unexpected POST list or status')
    require([r.args[0]-span.VA for r in tail if r.name == LOG] == [0x1f44ad, 0x1f44f7, 0x1f450d] and
            rows[-1].w0 == 137 and rows[-1].lr == syms[MARK]+0xa0 and rows[-1].frame == rows[-2].frame,
            'different messages or terminal caller')
    steps = [v.args[3] for v in rows if v.name == DRAW]
    require(steps == list(tcg.build.ORDER), 'unexpected status arguments')
    return {'steps': steps, 'after_s049': SUFFIX, 'list_result': rows[533].w0,
            'post_result': rows[537].w0, 'post_list_slots': rows[532].args[1], 'marker_draw_returns_from_s048': 14,
            's049_return': True, 's136_return': True, 'pe_entered': True, 'zalloc_return': True,
            's137_return': False, 'pe_return': False, 'matching_observed': False}


def extra(cpu, rows, syms):
    seq = [(i, v.name) for i, v in enumerate(rows) if v.name in post.EXTRA]
    require(seq[:3] == [(533, 'list.disabled'), (537, 'run.disabled'), (538, 'run.logged')] and
            seq[3:] == [(i, post.STOP) for i in range(560, len(rows))] and len(rows) > 560,
            'different branches or absent WFE')
    packets = cpu.split(' PC=')[1:]
    def x8(i):
        value, = re.findall(r'\bX08=([a-f0-9]{16})\b', packets[i])
        return int(value, 16)
    require(x8(533) == 46 and x8(537) == 0 and all(rows[i].psr == 0x204 for i, _ in seq) and
            all(r.w0 == 137 and r.lr == syms[post.STOP] and r.frame == rows[559].frame for r in rows[560:]),
            'different POST input or park state')
    return {'list_config_status': x8(533), 'run_flag_byte': x8(537), 'disabled_paths': True,
            'terminal_wfe_records': len(rows)-560, 'terminal_wfe_kc_offset': hex(syms[post.STOP]-span.VA),
            'post_tests_run': False}


def replay(d, prefix):
    require(d in PINS and cal.private(d) and sha(d/'run.json') == PINS[d], 'unknown trace')
    names = (*tcg.LOGS[d.parent], 'run.json')
    require(all((d/k).resolve(strict=True) == d/k and (d/k).is_file() and (d/k).stat().st_uid == os.getuid()
                and (d/k).stat().st_nlink == 1 and (d/k).stat().st_mode & 0o777 == 0o600
                and 0 < (d/k).stat().st_size < 12 << 20 for k in names), 'unexpected files')
    rec = json.loads((d/'run.json').read_bytes())
    pid = rec.pop('qemu_pid')
    with tempfile.TemporaryDirectory(dir=d.parent) as folder:
        tmp = Path(folder)
        expected = post.stage(tmp) if d == SECOND else tcg.stage(tmp, d.parent)
        require(rec == expected and type(pid) is int and pid > 0, 'different launch')
        old.check_files(tmp, rec)
    log = (d/'serial.log').read_text(errors='replace')
    require(log.count('DARWINBOOT: command line: ') == 1 and
            'DARWINBOOT: command line: '+tcg.args('default')+'\n' in log and log.count('Exiting boot services.') == 1 and
            re.fullmatch(r'qemu-system-aarch64: terminating on signal 15 from pid [1-9][0-9]* \([^\n]*\)\n',
                         (d/'qemu.log').read_text()), 'other guest initialization or termination')
    result = {'image': rec['files'][KEY], 'capture': {k: sha(d/k) for k in names}}
    if d == EARLY:
        require(tcg.early_trace((d/'trace.log').read_bytes()) == tcg.PCS and 'window head=0xA878000' in log,
                'unexpected early trace')
        result.update(filtered_pcs=list(map(hex, tcg.PCS)), tile_rgb_sha256=tcg.early.pixels(
                      (d/'frame.ppm').read_bytes(), split=True))
    else:
        cpu = (d/'cpu.log').read_text()
        rows, irq = records(cpu, rec['symbols'])
        require(not irq and all(r.name not in set(tcg.HALT)-{STOP} for r in rows), 'IRQ, panic or continued execution')
        if d == SECOND:
            result['post_paths'] = extra(cpu, rows, rec['symbols'])
        main = [r for r in rows if r.name not in post.EXTRA]
        result.update(records=len(rows), gate=checkpoints(main, rec['symbols'], prefix),
                      verified_pixels=pixels((d/'banks.bin').read_bytes()))
    return pid, rec['files'], result


def controls():
    require(cal.private(CONTROLS) and sha(CONTROLS/'verified.json') == CONTROL_PIN, 'control pin drift')
    report = json.loads((CONTROLS/'verified.json').read_bytes())
    for kind, decoder in (('counts', control.baseline.verify), ('prematch', control.verify)):
        for suffix in ('a', 'b'):
            base = CONTROLS/(suffix+'-'+kind)
            uart = base.with_suffix('.uart')
            require(sha(base.with_suffix('.elf')) == report[kind]['elf'] and sha(uart) == report[kind]['uart']
                    and decoder(uart.read_bytes()) == report[kind]['cases'], 'changed EL1 controls')
    return {k: len(v['cases']) for k, v in report.items()}


def verify():
    tcg.qualify()
    raw = b'kernel_do_post - done\0PE_lockdown_iokit\0'
    for work in (FIELD, WINDOW):
        with layout.fileset(work).open('rb') as f:
            f.seek(0x1f44f7)
            require(f.read(len(raw)) == raw, 'other log strings')
    ref = reference_rows()
    runs = [replay(d, ref) for d in (EARLY, FIRST, SECOND)]
    a, b, c = [item[2] for item in runs]
    require(len({p for p, _, _ in runs}) == 3 and runs[0][1] | {KEY: tcg.WIN_IMAGE} == runs[1][1] == runs[2][1] and
            b['gate'] == c['gate'] and b['capture']['banks.bin'] == c['capture']['banks.bin'] and
            b['verified_pixels'] == c['verified_pixels'] == 16384, 'nonidentical inputs or screen')
    return {'scope': 'Diskless TCG only. The field fileset was observed at the early VM gate only.',
            'field_early': a, 'narrow': b, 'narrow_post_paths': c, 'common_args': tcg.args('default'),
            'no_irq_or_psci_in_filtered_narrow_traces': True, 'twice_each_el1_control_cases': controls(),
            'control_sha256': CONTROL_PIN, 'same_530_events_and_masks_through_s049_draw_return': True,
            'previous_control_sha256': reference.WINDOW_PIN, 'surface_tested': False, 'install_ready': False}


if __name__ == '__main__':
    os.umask(0o077)
    require(len(sys.argv) == 1, 'local ledgers only')
    record(EVIDENCE, verify())
