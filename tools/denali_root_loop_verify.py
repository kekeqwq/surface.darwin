"""Verify linked return points, S140 pixels, the separate WFE trace and original POST result."""
import json
import os
import re
import struct
import sys
import tempfile
from pathlib import Path

import denali_prematch_verify as reference
import denali_root_loop_control as control
import denali_root_loop_post as post
import denali_root_loop_tcg as tcg
from denali_method_live import font
from denali_prematch_tcg import LOG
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
from denali_root_loop_tcg import (
    FIELD,
    KEY,
    LATE,
    MARK,
    RETURNS,
    STOP,
    VM,
    WINDOW,
    cal,
    layout,
    old,
    span,
)
from r0 import require, sha
from sources import ROOT

EARLY = FIELD/'ledger-root-loop-0hebskya'
FIRST = post.BASELINE
SECOND = WINDOW/'ledger-post-wbcydjkv'
PINS = {EARLY: '8f080405c5b4f5a5ad80e94ae0632290e989432f41b03157908b60f0306548f0',
        FIRST: post.PIN, SECOND: '111620574312a1cd064a1c3cc05a476c18e82e8cc9f08fc68ebbc38126aeb994'}
CONTROLS = ROOT/'build/root-loop-control-6f3kkh81'
CONTROL_PIN = 'a1b98f4279c9a850d81c597d515f6aa3a211d7e2d678d15839afabbd55225b34'
EVIDENCE = ROOT/'evidence/denali-root-loop-tcg.json'
BASE_PIN = 'cc63a53c52b94b6b23dd44f0f92142a1c2a236c05093cea5038c9fe2ac7066eb'
ORDER = (*tcg.parent.build.ORDER, 138, 140)
SUFFIX = ['s137.return', tcg.MATCH, tcg.NUB, *PAINT, 's138.return', tcg.FACTORY, tcg.INIT,
          tcg.THREAD, 'thread.return', tcg.TAG, 'tag.return', 'init.return', 'loop.return', *PAINT, STOP]
NVRAM = ('__ZN14IODTNVRAMDiags5startEP9IOService', '__ZN25IODTNVRAMPlatformNotifier5startEP9IOService',
         '__ZN18IODTNVRAMVariables5startEP9IOService')


def pixels(raw):
    require(len(raw) == 64*3200, 'incomplete frame')
    table = {v: k for k, v in font().items()}
    cells = (struct.pack('<I', 0xff20e040)*12+struct.pack('<I', 0xff000000)*4)*12
    white = (b'\xff'*128+bytes(128))*3+b'\xff'*128
    for y in range(32):
        for i, ch in enumerate('S140'):
            bits = table[ch][(y-2)//4] if 2 <= y < 30 else 0
            expected = tuple(0xffffffff if x < 20 and bits & (16 >> (x//4)) else 0xff000000 for x in range(24))
            require(struct.unpack_from('<24I', raw, y*3200+96*i) == expected, 'wrong terminal glyph')
        # Four white milestones, S136/137 in the last half-slot, and all ten earlier green cells.
        base = (y+32)*3200
        require(raw[base+384*4:base+800*4] == white+cells, 'wrong lower milestones, guard or progress')
        left = struct.unpack_from('<96I', raw, base+16*4)
        require(left == (0xff20e040,)*24+(0xff000000,)*40+(0xff20e040,)*24+(0xff000000,)*8,
                'missing pre-factory, mixed results or damaged guard')
    return 32*(96+416+96)


def reference_rows():
    d = reference.FIRST
    require(sha(reference.EVIDENCE) == BASE_PIN and all(sha(d/k) == h for k, h in
            json.loads(reference.EVIDENCE.read_bytes())['narrow']['capture'].items()), 'other S137 control')
    syms = json.loads((d/'run.json').read_bytes())['symbols']
    rows, irq = records((d/'cpu.log').read_text(), syms)
    require(not irq and len(rows) == 557 and rows[-1].name == STOP and rows[-1].w0 == 137, 'reference stop')
    reference.checkpoints(rows, syms, reference.reference_rows())
    return rows[:-1]


def early_registrations(rows, syms, *, wide=False):
    # The general registerService filter also sees three *different* NVRAM services early on.
    # Resolve all of them and bind their caller frames, target IDs and phase.
    calls = (tcg.matching.REGISTER, tcg.matching.MATCH, tcg.matching.JOB)
    sites = [159, 163, 167]
    observed = [(i, r.name) for i, r in enumerate(rows) if r.name in tcg.FORBIDDEN]
    require(observed == [(i+j, k) for i in sites for j, k in enumerate(calls)], 'new dispatch or controller activity')
    actual = tcg.symbols(WINDOW, set(NVRAM))
    shift = 4096 if wide else 0
    receivers = set()
    for i, k, off in zip(sites, NVRAM, (0x13c, 0xd0, 0x84), strict=True):
        a, b, c = rows[i:i+3]
        require(a.lr == span.VA+0x4648000+actual[k][0]+off+shift and b.lr == c.lr == syms[calls[0]]+0x134 and
                a.args[0] == b.args[0] == c.args[0] != 0 and a.psr == b.psr == c.psr == 0x3c4 and
                rows[i+3].name == tcg.THREAD, 'unknown early registration')
        receivers.add(a.args[0])
    require(len(receivers) == 3 and rows[571].name == tcg.NUB and rows[571].args[0] not in receivers,
            'early registration for the root or duplicate')
    return list(NVRAM)


def loop(rows, syms, *, wide=False):
    require([r.name for r in rows[569:]] == SUFFIX, 'different root sequence')
    registrations = early_registrations(rows, syms, wide=wide)
    returned, matching, nub, first = rows[569:573]
    factory, init, thread, status, tag, tagged, initialized, got, final = rows[578:587]
    require(returned.w0 == 1 and matching.lr == syms['pe.return'] and nub.lr == syms['root.return'] and
            nub.args[0] and first.lr == syms['s138.return'] and first.w0 == 138 and
            first.frame == rows[577].frame == factory.frame == got.frame == final.frame and
            factory.lr == syms['loop.return'] and init.lr == syms['init.return'] and init.frame == initialized.frame and
            thread.lr == syms['thread.return'] and thread.frame == status.frame == tag.frame == tagged.frame and
            tag.lr == syms['tag.return'] and tag.args[0] and tag.args[1] == 4 and
            thread.args[0] & 0xffffffff == syms[tcg.MAIN] & 0xffffffff and thread.args[2] == init.args[0]+0x30 and
            init.args[0] == thread.args[1] == got.args[0] != 0 and got.args[0] != nub.args[0] and
            status.w0 == 0 and initialized.w0 == 1 and final.lr == syms['terminal.return'] and final.w0 == 140 and
            rows[-1].w0 == 140 and rows[-1].lr == syms[MARK]+0xa4 and rows[-1].frame == rows[-2].frame and
            not any(x.name in (tcg.MAIN, 'factory.null', 'pe.return', 'root.return', 'terminal.return') for x in rows),
            'not a successful work loop or failure to park')
    return {'early_registration_callers': registrations, 'root_was_an_early_receiver': False,
            'kernel_thread_start_return': status.w0, 'thread_tag': tag.args[1], 'init_return': initialized.w0,
            'same_non_null_workloop': True, 'thread_main_seen': False, 'root_registration_seen': False,
            'root_return_seen': False, 'armcpu_seen': False, 'bsd_seen': False}


def checkpoints(rows, syms, prefix):
    require(len(rows) == 592 and rows[436].name == REMOVE and len(prefix) == 556, 'wrong event count')
    extras = {tcg.THREAD, *tcg.FORBIDDEN}
    main = [r for r in rows[:569] if r.name not in extras]
    require([(r.name, r.psr) for r in main] == [(r.name, r.psr) for r in prefix] and
            [i for i, r in enumerate(rows) if r.name == tcg.THREAD] == [155, 162, 166, 170, 580],
            'changed S137 prelude or threads')
    for a, b in zip(prefix[423:], main[423:], strict=True):
        if a.name in (PROTECT, REPORT, DRAW):
            require(a.args == b.args, 'other protection range or display parameters')
        if a.name in (VM, RELEASE):
            require(a.args[:2] == b.args[:2], 'other KVA argument')
    tail = rows[436:]
    require(all(v.psr == (0x3c4 if v.name in PAINT[1:] else 0x204) for v in tail), 'interrupt mask changed')
    returns = RETURNS | LATE | {'draw.return': (MARK, 0x74, VM)}
    for k, (_, _, target) in returns.items():
        callers = [i for i, r in enumerate(tail) if r.name == target and r.lr == syms[k]]
        after = [i for i, r in enumerate(tail) if r.name == k]
        require(len(callers) == (16 if k == 'draw.return' else 1), 'other return address '+k)
        if k in ('pe.return', 'root.return'):
            require(not after, 'late continuation')
        else:
            require(len(callers) == len(after) and all(i < j and tail[i].frame == tail[j].frame
                    for i, j in zip(callers, after, strict=True)), 'different caller frame '+k)
    bootargs = next(v.args[0] for v in tail if v.name == FINALIZE)
    require([v.w0 for v in tail if v.name == MARK] == list(ORDER[2:]), 'other stage order')
    for i, v in enumerate(tail):
        if v.name != MARK:
            continue
        step = v.w0
        require([q.name for q in tail[i:i+5]] == list(PAINT), 'partial paint')
        vm, report, draw, done = tail[i+1:i+5]
        site = 'terminal.return' if step == 140 else f's{step}.return'
        require(v.lr == syms[site] and vm.args[:2] == (bootargs, step) and done.w0 == 1 and
                report.args == (50 if step >= 126 else step, 7, 0 if step in (134, 135, 49, 136, 137, 138, 140) else 7, 50)
                and draw.args == (0x3e800000, 800, 0, step), 'wrong tile or marker arguments')
    require(main[532].args[:2] == main[535].args[:2] and main[532].args[0] and main[532].args[1] == 28 and
            main[532].lr == syms['list.return'] and (main[533].w0, main[536].w0, main[537].w0) == (5, 0, 0) and
            [r.args[0]-span.VA for r in tail if r.name == LOG] == [0x1f44ad, 0x1f44f7, 0x1f450d] and
            [v.args[3] for v in rows if v.name == DRAW] == list(ORDER), 'list, POST or marker drift')
    return {'steps': list(ORDER), 'after_s137_draw': SUFFIX, 's137_return': True, 'matching_entered': True,
            'marker_draw_returns_from_s048': 16, 's138_return': True, 's140_return': False,
            'work_loop': loop(rows, syms)}


def extra(cpu, rows, syms):
    seq = [(i, v.name) for i, v in enumerate(rows) if v.name in post.EXTRA]
    require(seq[:3] == [(546, 'list.disabled'), (550, 'run.disabled'), (551, 'run.logged')] and
            seq[3:] == [(i, post.STOP) for i in range(595, len(rows))] and len(rows) > 595,
            'different branches or absent WFE')
    packets = cpu.split(' PC=')[1:]
    def x8(i):
        value, = re.findall(r'\bX08=([a-f0-9]{16})\b', packets[i])
        return int(value, 16)
    require(x8(546) == 46 and x8(550) == 0 and all(rows[i].psr == 0x204 for i, _ in seq) and
            all(r.w0 == 140 and r.lr == syms[post.STOP] and r.frame == rows[594].frame for r in rows[595:]),
            'different POST input or park state')
    return {'list_config_status': x8(546), 'run_flag_byte': x8(550), 'disabled_paths': True,
            'terminal_wfe_records': len(rows)-595, 'terminal_wfe_kc_offset': hex(syms[post.STOP]-span.VA),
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
    for kind, decoder in (('counts', control.baseline.verify), ('root_loop', control.verify)):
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
            b['verified_pixels'] == c['verified_pixels'] == 19456, 'nonidentical inputs or screen')
    return {'scope': 'Diskless TCG only. The field fileset was observed at the early VM gate only.',
            'field_early': a, 'narrow': b, 'narrow_post_paths': c, 'common_args': tcg.args('default'),
            'no_irq_or_psci_in_filtered_narrow_traces': True, 'twice_each_el1_control_cases': controls(),
            'control_sha256': CONTROL_PIN, 'same_556_events_and_masks_through_s137_draw_return': True,
            'previous_control_sha256': BASE_PIN, 'surface_tested': False, 'install_ready': False}


if __name__ == '__main__':
    os.umask(0o077)
    require(len(sys.argv) == 1, 'local ledgers only')
    record(EVIDENCE, verify())
