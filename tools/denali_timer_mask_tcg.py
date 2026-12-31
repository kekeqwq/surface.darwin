"""Diskless controls for the guarded IMASK pulse on an inherited, expired CNTV."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile

import denali_handoff_marker as marker
from denali_gic_survey_tcg import capture_frame, link_fixture
from denali_smp_virt import QEMU_SHA
from denali_timer_clear_tcg import ACTIVE, CONFIG, ENABLE, PENDING, PPI, accesses, check_field_page
from denali_timer_preflight_tcg import terminal, verify_tiles
from denali_timer_snapshot_tcg import TRACE, check_samples
from lease import firmware
from marker_rehearsal import DWELL_MARKER_SHA, MASK_MARKER_SHA, SNAPSHOT_MARKER_SHA
from r0 import require, sha
from sources import ROOT

DUE = ('WAKER', 'DUE')
OBSERVED = '10101010'
GREEN, BLUE, YELLOW = 0xff00ff00, 0xff0000ff, 0xffffff00
# Baseline executes the previous snapshot page with an identical wrapper.
CASES = {
    'baseline': (DUE, OBSERVED, GREEN),
    'source': (DUE, OBSERVED, GREEN),
    'sticky': (DUE + ('PENDING',), OBSERVED, YELLOW),
    'active': (DUE + ('ACTIVE',), '10101011', BLUE),
    'enabled': (DUE + ('BUSY',), '10101110', BLUE),
    'edge': (DUE + ('EDGE',), '11101010', BLUE),
    'masked': (DUE + ('MASKED',), '10111000', BLUE),
    'future': (('WAKER', 'CNTV', 'PENDING'), '10100010', BLUE),
    'disabled': (('WAKER', 'PENDING'), '10010010', BLUE),
    'awake': (('DUE',), '00101010', BLUE),
    'context': (DUE, None, 0xff909090),
    'pre': (DUE, OBSERVED, 0xffff00ff),
    'post': (DUE, OBSERVED, 0xff00ffff),
    'cleanup': (DUE, OBSERVED, 0xffff0000),
}
DWELL_CASES = {
    **CASES, 'baseline': CASES['sticky'],  # deployed IMASK page, 64 pending reads
    'other': (DUE + ('OTHER',), OBSERVED, GREEN),
    'partial': (DUE, OBSERVED, 0xff00ffff),
    'budget': (DUE, OBSERVED, 0xffa000ff),
}
FAULTS = ('pre', 'post', 'cleanup')
REPEATS = ('source', 'sticky', *FAULTS)
DWELL_FAULTS = (*FAULTS, 'partial', 'budget')
DWELL_REPEATS = ('source', 'sticky', 'other', *DWELL_FAULTS)
# Existing TB after the CTL/CVAL checks, before packing w2[27] into w26.
SAMPLE_PC = 0x40080644
GAP_TICKS = (0, 2400, 2400, 4800, 9600, 19200, 38400, 76800)
MASK = b'arm_gt_ctl_write gt_ctl_write: timer 1 value 0x3\ngicv3_redist_set_irq GICv3 redistributor 0x0 interrupt 27 level changed to 0\n'
RESTORE = b'arm_gt_ctl_write gt_ctl_write: timer 1 value 0x1\ngicv3_redist_set_irq GICv3 redistributor 0x0 interrupt 27 level changed to 1\n'


def timed_rows(case):
    if case in ('source', 'other'):
        return '0'*8, '0'*11+'10000'  # only PPI27 follows 1 -> 0 -> 1
    if case == 'sticky':
        return '1'*8, '0'*16
    return None


def timed_reads(middle, case, pending):
    """Match each ISPENDR0 read with an independent CPU trace from the same iteration."""
    count = {'budget': 1, 'partial': 4, 'post': 0}.get(case, 8)
    lines = middle.splitlines(keepends=True)
    require(len(lines) == 13*count, 'missing or extra timed read/checkpoint')
    ticks, words = [], []
    remaining = 0x800001
    packed = 0x55
    for i in range(count):
        line, *cpu = lines[i*13:(i+1)*13]
        require(accesses(line) == [('read', PENDING, pending)], 'wrong timed MMIO')
        words.append(line)
        fields = b''.join(cpu[:-1]).split()
        names = ['PC', *(f'X{n:02}' for n in range(31)), 'SP']
        require(len(fields) == len(names) and all(re.fullmatch(name.encode()+rb'=[0-9a-f]{16}', field)
                for name, field in zip(names, fields)), 'malformed timed CPU trace')
        state = re.fullmatch(rb'PSTATE=([0-9a-f]{16}) [NZCV-]{4} EL1h  BTYPE=0\n', cpu[-1])
        require(state and int(state[1], 16) & 0xc0 == 0xc0, 'unmasked or unexpected CPU state')
        pc, *x = (int(field.split(b'=')[1], 16) for field in fields)
        require(pc == SAMPLE_PC and x[1:5] == [0x80b0000, pending, i, PPI | pending] and
                x[9:13] == [1, 0, 3, 0] and x[26] == packed, 'wrong dwell sample registers')
        if i == 0:
            origin = x[13]
        before, after = x[5]-origin, x[16]-origin
        require(x[13] == origin and 0 <= before <= after < 614400 and x[6] == after and
                x[7] == (GAP_TICKS[i] if i else 1200) and 0 < x[8] < remaining and
                (before - ticks[-1][1] >= GAP_TICKS[i] if i else before == 0), 'unverified sample spacing')
        ticks.append([before, after])
        remaining = x[8]
        packed |= int(bool(pending & PPI)) << (8+i)
    return b''.join(words), ticks


def group_setup(group):
    """Exact QEMU-only witness: ARE and DS set, both group forwarding bits clear."""
    require(group in (0, 1), 'invalid PPI group')
    mask = 0xffff0000 if group else 0
    return (b'gicv3_dist_read GICv3 distributor read: offset 0x0 data 0x50 size 4 secure 0\n'
            b'gicv3_dist_read GICv3 distributor read: offset 0x4 data 0x37a0008 size 4 secure 0\n' +
            b''.join(f'gicv3_redist_{op} GICv3 redistributor 0x0 {op}: offset 0x10080 data {mask:#x} size 4 secure 0\n'
                     .encode() for op in ('write', 'read')))


def check_trace(data, case, *, dwell=False, group=None):
    if group is not None:
        setup = group_setup(group)
        require(dwell and case in ('source', 'sticky') and data.startswith(setup), 'wrong group setup')
        ticks, io = check_trace(data[len(setup):], case, dwell=True)
        return ticks, setup + io
    if dwell and case == 'baseline':
        return check_trace(data, 'sticky')
    flags, bits, _ = (DWELL_CASES if dwell else CASES)[case]
    if case not in ('source', 'sticky', 'post', 'cleanup', 'partial', 'budget', 'other'):
        check_samples(data, flags, bits)  # no writes beyond fixture and optional WAKER
        return [], data
    before, masked, rest = data.partition(MASK)
    middle, restored, after = rest.partition(RESTORE)
    require(masked and restored, 'missing ordered CNTV mask/deassert and restore/reassert')
    check_samples(before, flags, bits)
    extra = (1 << 28) if 'OTHER' in flags else 0
    ticks = []
    if dwell:
        pending = extra | (PPI if case == 'sticky' else 0)
        middle, ticks = timed_reads(middle, case, pending)
    require(all(line.startswith(b'gicv3_redist_read ') for line in (middle+after).splitlines()),
            'extra timer/IRQ event or GIC write during pulse')
    low = [('read', PENDING, 0)]
    if dwell:
        low = [('read', PENDING, pending)] * len(ticks)
    elif case == 'sticky':
        low = [('read', PENDING, PPI)] * 64
    elif case == 'post':
        low = []  # injected data abort immediately after mask, before first poll
    require(accesses(middle) == low, f'{case}: unexpected pending while masked')
    high = [('read', CONFIG, 0), ('read', ENABLE, 0), ('read', ACTIVE, 0), ('read', PENDING, PPI | extra)]
    require(accesses(after) == ([] if case == 'cleanup' else high), f'{case}: wrong restore observations')
    return ticks, before+masked+middle+restored+after


def inspect(run, case, *, dwell=False, group=None):
    code = (run/'marker.text').read_bytes()
    if case not in (DWELL_FAULTS if dwell else FAULTS):
        current = DWELL_MARKER_SHA if dwell else MASK_MARKER_SHA
        prior = MASK_MARKER_SHA if dwell else SNAPSHOT_MARKER_SHA
        check_field_page(code, prior if case == 'baseline' else current)
    require((run/'survey.elf').read_bytes().count(code) == 1, 'unexpected marker in guest')
    ticks, io = check_trace((run/'qemu.log').read_bytes(), case, dwell=dwell, group=group)
    _, bits, color = (DWELL_CASES if dwell else CASES)[case]
    rows = timed_rows(case) if dwell else None
    verify_tiles((run/'frame.raw').read_bytes(), color, bits_row=bits, timed_rows=rows)
    record = {'entry': bits, 'result': hex(color), 'elf_sha256': sha(run/'survey.elf'),
              'trace_sha256': sha(run/'qemu.log'), 'frame_sha256': sha(run/'frame.raw')}
    if dwell:
        record.update(sample_ticks=ticks, io_sha256=hashlib.sha256(io).hexdigest(), rows=list(rows or ()))
    if group is not None:
        record.update(ppi_group=group, post_setup_io_sha256=hashlib.sha256(io[len(group_setup(group)):]).hexdigest())
    return record


def stable(record):
    # Absolute CNTVCT and fractional tick phase can vary. All raw trace hashes
    # are retained and each repeat must independently satisfy every time bound.
    if not record.get('sample_ticks'):
        return record
    return {k: v for k, v in record.items() if k not in ('sample_ticks', 'trace_sha256')}


def verify_capture(work, *, dwell=False):
    prefix = 'timer-dwell-tcg-' if dwell else 'timer-imask-tcg-'
    require(work.parent == ROOT/'build' and work.name.startswith(prefix) and
            work.stat().st_uid == os.geteuid() and work.stat().st_mode & 0o777 == 0o700,
            'expected a private IMASK capture')
    report = json.loads((work/'verified.json').read_text())
    repeats = DWELL_REPEATS if dwell else REPEATS
    require(report['qemu_sha256'] == QEMU_SHA and report['field_sha256'] == (DWELL_MARKER_SHA if dwell else MASK_MARKER_SHA)
            and set(report['cases']) == set(DWELL_CASES if dwell else CASES), 'wrong IMASK controls')
    if dwell:
        require(set(report['repeats']) == set(repeats), 'incomplete timed controls')
    for case, record in report['cases'].items():
        require(inspect(work/case, case, dwell=dwell) == record, f'{case}: evidence drift')
        if case in repeats:
            again = inspect(work/(case+'-repeat'), case, dwell=dwell)
            require(stable(again) == stable(record) and (not dwell or again == report['repeats'][case]),
                    f'{case}: repeat drift')


def capture(qemu, dest, case, *, dwell=False, group=None):
    dest.mkdir()
    timed = dwell and case != 'baseline'
    flags, _, _ = (DWELL_CASES if dwell else CASES)[case]
    marker.assemble(dest, probe=True, wake=True, snapshot=True, mask=dwell or case != 'baseline', dwell=timed,
                    tcg=True, fault=case if case in (DWELL_FAULTS if dwell else FAULTS) else None)
    defines = ['-DDENALI_TIMER_TC_ENTRY=1', *(f'-DDENALI_TIMER_TC_{s}=1' for s in flags)]
    trace = TRACE
    if group is not None:
        require(dwell and group in (0, 1) and case in ('source', 'sticky'), 'wrong group comparison')
        defines.append(f'-DDENALI_TIMER_TC_GROUP={group}')
        trace += ('gicv3_dist_read', 'gicv3_dist_badread', 'gicv3_dist_write', 'gicv3_dist_badwrite')
    link_fixture(dest, defines)
    hz = 20000000 if case == 'context' else 19200000
    capture_frame(qemu, dest, terminal, cpu=f'cortex-a710,cntfrq={hz}', smp='1', trace=trace,
                  sample_pc=SAMPLE_PC if timed else None)
    return inspect(dest, case, dwell=dwell, group=group)


def group_control(qemu):
    # Separate capture: never accepted as a field prerequisite by verify_capture.
    work = Path(tempfile.mkdtemp(prefix='timer-group-tcg-', dir=ROOT/'build'))
    print(work, flush=True)
    report = {'qemu_sha256': QEMU_SHA, 'field_sha256': DWELL_MARKER_SHA, 'cases': {}, 'repeats': {}}
    for case in ('source', 'sticky'):
        for group in (0, 1):
            key = f'g{group}-{case}'
            for section, suffix in (('cases', ''), ('repeats', '-repeat')):
                dest = work/(key+suffix)
                record = capture(qemu, dest, case, dwell=True, group=group)
                report[section][key] = record
                require(stable(record) == stable(report['cases'][key]), 'group repeat mismatch')
            print(key, *record['rows'])
        a, b = (report['cases'][f'g{g}-{case}'] for g in (0, 1))
        require(a['io_sha256'] != b['io_sha256'] and a['post_setup_io_sha256'] == b['post_setup_io_sha256']
                and a['frame_sha256'] == b['frame_sha256'], 'group-dependent observations changed')
    (work/'verified.json').write_text(json.dumps(report, indent=2)+'\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--dwell', action='store_true', help='test timed pending and cross-PPI rows')
    mode.add_argument('--group-control', action='store_true', help='compare Group 0/1 on timed source and sticky fixtures')
    args = parser.parse_args()
    dwell = args.dwell
    qemu, _ = firmware()
    require(os.geteuid() != 0 and sha(qemu) == QEMU_SHA, 'non-root and pinned QEMU required')
    os.umask(0o077)
    if args.group_control:
        return group_control(qemu)
    prefix = 'timer-dwell-tcg-' if dwell else 'timer-imask-tcg-'
    work = Path(tempfile.mkdtemp(prefix=prefix, dir=ROOT/'build'))
    print(work, flush=True)
    cases = DWELL_CASES if dwell else CASES
    results = {name: capture(qemu, work/name, name, dwell=dwell) for name in cases}
    repeats = {}
    for name in (DWELL_REPEATS if dwell else REPEATS):
        repeats[name] = capture(qemu, work/(name+'-repeat'), name, dwell=dwell)
        require(stable(repeats[name]) == stable(results[name]), f'{name}: repeat mismatch')
    report = {'qemu_sha256': QEMU_SHA, 'field_sha256': DWELL_MARKER_SHA if dwell else MASK_MARKER_SHA, 'cases': results}
    if dwell:
        report['repeats'] = repeats
    (work/'verified.json').write_text(json.dumps(report, indent=2)+'\n')
    verify_capture(work, dwell=dwell)
    for name, record in results.items():
        print(name, record['entry'], record['result'], *record.get('rows', []))


if __name__ == '__main__':
    main()
