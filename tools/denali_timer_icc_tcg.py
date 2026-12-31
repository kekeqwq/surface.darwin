"""CPU0 GIC interface: counted non-acknowledging reads with a terminal pixel report."""
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import tempfile

import denali_timer_pair_tcg as pair
import denali_timer_route_tcg as route
import denali_timer_source_tcg as source
from marker_rehearsal import ICC_MARKER_SHA
from r0 import require, sha
from sources import ROOT

APP = 'ff290bee40ac2045eff32f9d4a413101f617e7e4a854f6c928434bd89df1f81d'
STALE = '23627650219a66db058e03ed7498aa755d1841c955d530f0d564bd9c2de2510f'
TRACE = source.TRACE + ('gicv3_icc_*',)
CASES = {
    **route.CASES,
    'priority': (('WAKER', 'DUE', 'ICC'), '10101010'),
    'no-forward': (('DUE', 'BUSY', 'ICC'), '00101110'),
    'no-enable': (('DUE', 'ICC', 'FORWARD'), '00101010'),
    'reportable': (('DUE', 'BUSY', 'ICC', 'FORWARD'), '00101110'),
    'no-gic': (('DUE', 'ICC'), '00101010'),
    'no-sre': (('DUE', 'ICC'), '00101010'),
    'partial': (('DUE', 'ICC'), '00101010'),
}
REPEATS = ('due', 'priority', 'no-forward', 'no-enable', 'reportable', 'two-state', 'fault', 'partial', 'no-sre', 'no-gic')
INJECT = {'fault': 'group', 'partial': 'icc', 'no-gic': 'no-gic', 'no-sre': 'no-sre'}
TEST_PAGES = {'fault': 'a0eb1d7f36f2ce1fa407baab806a25cc05bf79953098196d58eaecc1ef87e421',
              'partial': 'e34fac1ba2e622f4d5893a2a16a0bd4d2a68da1a620067c5ea9498bd714ba113',
              'no-gic': 'f476f981f78ac813599d9a2873de2ac97ac92666980cfa2251335dcfa6acc302',
              'no-sre': 'd39f69102a699d802dbe6371bad7dcef94fce682e3198403ab7dba934071802f'}
COLORS = {'G': 0xff00ff00, 'Y': 0xffffff00, 'C': 0xff00ffff}
FIELDS = ('SRE_low3', 'PMR', 'RPR', 'IGRPEN1', 'CTLR_low2', 'HPPIR1')


def decode(rows, *, bpr=False, echo=False):
    """Decode a field photo without substituting virt defaults for unread registers."""
    require(len(rows) == 3 and re.fullmatch('[GYC][01]{32}', rows[0]) and
            all(re.fullmatch('[01]{32}', r) for r in rows[1:]), 'incomplete ICC frame')
    state = rows[0][0]
    require(not (bpr and echo), 'ambiguous ICC layout')
    require(not (echo or bpr) or state != 'C', 'use the SYNDROME decoder for local exceptions')
    first, cpu, pending = (int(r[-32:][::-1], 2) for r in rows)
    n, gic = pending >> 29, (cpu >> 24) & 15
    values = [(cpu >> 28) & 7, cpu >> 8 & 255, cpu >> 16 & 255, cpu >> 31,
              pending >> 27 & 3, pending & 0xffffff]
    require(first & (1 << 12) and (first & 4 or not first & 16), 'invalid ICC access or ISTATUS')
    require(n <= 6 and not any(values[n:]), 'nonzero unread ICC fields or invalid count')
    stopped = gic not in (1, 3) or n > 0 and not values[0] & 1
    if stopped:
        require(state == 'Y' and n == int(gic in (1, 3)), 'wrong ICC guard stop')
    else:
        require(state == ('G' if n == 6 else 'C'), 'inconsistent ICC progress')
    fields = FIELDS
    if bpr or echo:
        # These two copies are from the SAME sample. The separate ECHO
        # sample can differ: report that difference rather than rejecting it.
        require(n != 6 or pending & 3 == values[4], 'ICC_CTLR duplicate bits disagree')
        fields = FIELDS[:-1]+('CTLR_repeat_low3' if echo else 'BPR1',)
        values[-1] >>= 21
    result = {'WETMSIPA': rows[0][1:9], 'GICD_CTLR_low8': first >> 8 & 255, 'GICD_TYPER_low16': first >> 16,
            'PPI27_priority': cpu & 255, 'PFR0_GIC': gic, 'PPI27_group_bit': pending >> 24 & 1,
            'GICD_RWP': pending >> 25 & 1, 'GICR_RWP': pending >> 26 & 1, 'completed': n,
            'ICC': {k: v if i < n else None for i, (k, v) in enumerate(zip(fields, values))}}
    if bpr or echo:
        result['ICC']['CTLR_low21'] = pending & 0x1fffff if n == 6 else None
    if echo:
        result['ICC']['CTLR_low3_equal'] = (pending & 7) == values[-1] if n == 6 else None
    return result


def redist(offset, value, action='read'):
    return (f'gicv3_redist_{action} GICv3 redistributor 0x0 {action}: offset {offset:#x} '
            f'data {value:#x} size {8 if offset == 8 else 4} secure 0\n').encode()


def dist(offset, value, action='read'):
    return f'gicv3_dist_{action} GICv3 distributor {action}: offset {offset:#x} data {value:#x} size 4 secure 0\n'.encode()


def icc(reg, value, action='read'):
    event = {'IGRPEN1': 'igrpen', 'BPR1': 'bpr'}.get(reg, reg.lower())
    return f'gicv3_icc_{event}_{action} GICv3 ICC_{reg} {action} cpu 0x0 value {value:#x}\n'.encode()


def wake():
    return redist(0x14, 6)+redist(0x14, 4, 'write')+redist(0x14, 0)


def prefix(bits, ctlr, group):
    return (redist(8, 0x1000011)+(wake() if bits[0] == '1' else redist(0x14, 0))+
            redist(0x10c04, 0)+redist(0x10100, int(bits[5]) << 27)+redist(0x10200, int(bits[6]) << 27)+
            redist(0x10300, 0)+redist(0x10080, group)+dist(0, ctlr)+dist(4, 0x37a0008))


def setup(flags, *, preset_bpr=False, preset_ctlr=False):
    # All writes below precede marker entry, in the diskless wrapper only.
    start = b'' if 'WAKER' in flags else wake()
    if 'BUSY' in flags:
        start += redist(0x10100, 1 << 27, 'write')
    start += redist(0x10418, 0x80402010, 'write')+redist(0x10080, 1 << 27, 'write')
    start += icc('PMR', 0xd0, 'write')+icc('IGRPEN1', 1, 'write')
    require(not (preset_bpr and preset_ctlr), 'mixed diskless control')
    if preset_bpr:
        start += icc('BPR1', 6, 'write')
    if preset_ctlr:
        start += icc('CTLR', 2, 'write')
    if 'FORWARD' in flags:
        start += dist(0, 0x52, 'write')
    return (start+b'arm_gt_cval_write gt_cval_write: timer 1 value 0x0\n'
            b'arm_gt_ctl_write gt_ctl_write: timer 1 value 0x1\n'
            b'gicv3_redist_set_irq GICv3 redistributor 0x0 interrupt 27 level changed to 1\n')


def check_trace(data, case, *, bpr=False, echo=False):
    require(not (bpr and echo), 'ambiguous ICC trace')
    if case in ('context', 'fault'):
        route.check_samples(data, *CASES[case], route=case == 'context')
        return None
    firmware = case == 'efi'
    flags, bits = ((), '10000000') if firmware else CASES[case]
    seeded = 'ICC' in flags
    priority = 0x80808080 if firmware else 0x80402010 if seeded else 0
    pmr = 0xf8 if firmware else 0xd0 if seeded else 0
    preset_bpr = bpr and case == 'priority'
    preset_ctlr = echo and case == 'priority'
    cpu_ctlr = 0x8c02 if preset_ctlr else 0x8c00
    if echo:
        last = ('CTLR', cpu_ctlr)
    elif bpr:
        last = ('BPR1', 7 if firmware else 6 if preset_bpr else 3)
    else:
        last = ('HPPIR1', 27 if case == 'reportable' else 1023)
    n = {'no-gic': 0, 'no-sre': 1, 'partial': 2}.get(case, 6)
    # QEMU exposes no tracepoint for PFR0 or SRE. The audited MRS list,
    # count and visible pixels cover those two reads. All later reads have events.
    tail = redist(0, 2)+redist(0x10418, priority)
    for name, value in [('PMR', pmr), ('RPR', 255), ('IGRPEN1', int(seeded)),
                        ('CTLR', cpu_ctlr), last][:max(0, n-1)]:
        tail += icc(name, value)
    require(data.endswith(tail), 'unexpected ICC or redistributor tail')
    body = data[:-len(tail)]
    ctlr = 0x52 if 'FORWARD' in flags else 0x10 if case == 'two-state' else 0x50
    if firmware:
        end = icc('IGRPEN1', 0, 'write')+dist(0, 0, 'write')
        require(body.endswith(end+prefix(bits, ctlr, 0xffffffff)), 'wrong post-firmware ICC survey')
    elif seeded:
        require(body == setup(flags, preset_bpr=preset_bpr, preset_ctlr=preset_ctlr)+prefix(bits, ctlr, 1 << 27),
                'unexpected ICC setup, MMIO or IRQ')
    else:
        route.check_samples(body, flags, bits, route=True)
    fields = FIELDS[:-1]+('CTLR_repeat_low3' if echo else last[0],)
    expected = [6 if case == 'no-sre' else 7, pmr, 255, int(seeded), cpu_ctlr & 3, cpu_ctlr & 7 if echo else last[1]]
    reads = dict(zip(fields, expected[:n]+[None]*(6-n)))
    if bpr or echo:
        reads['CTLR_low21'] = cpu_ctlr if n == 6 else None
    if echo:
        reads['CTLR_low3_equal'] = True if n == 6 else None
    return {'WETMSIPA': bits, 'GICD_CTLR_low8': ctlr, 'GICD_TYPER_low16': 0x408 if case == 'two-state' else 8,
            'PPI27_priority': priority >> 24, 'PFR0_GIC': int(case != 'no-gic'),
            'PPI27_group_bit': int(firmware or seeded or case == 'matrix'), 'GICD_RWP': 0, 'GICR_RWP': 0,
            'completed': n, 'ICC': reads}


def read_rows(raw, status):
    rows = []
    for j in range(3):
        row = ''
        for i in range(32):
            x = 84+20*(i+int(i >= 16)+int(not j and i >= 8))
            pixel, = struct.unpack_from('<I', raw, j*20*route.STRIDE+4*x)
            row += str(int(pixel == 0xffffffff))
        rows.append(row)
    # Same cell positions as ROUTE, but the last two rows are different quantities.
    route.verify_tiles(raw, COLORS[status], bits_row=rows[0][:8], dist_bits=rows[0][8:16], typer_bits=rows[0][16:],
                       route_masks=[row[i:i+16] for row in rows[1:] for i in (0, 16)])
    rows[0] = status+rows[0]
    return rows


def check_frame(raw, case, expected, *, bpr=False, echo=False):
    if expected is None:
        route.verify_tiles(raw, 0xff909090 if case == 'context' else 0xff00a0a0)
        return None
    status = 'C' if case == 'partial' else 'Y' if case in ('no-sre', 'no-gic') else 'G'
    rows = read_rows(raw, status)
    require(decode(rows, bpr=bpr, echo=echo) == expected, 'ICC trace and display differ')
    return rows


def inspect(run, case):
    if case in source.RUNS:
        result = source.survey_files(run, case, STALE if case in pair.RETRY_RUNS else APP, b'ICC', 0, ICC_MARKER_SHA)
        if case == pair.EFI_REFUSE:
            return result
        case = 'efi'
    else:
        code = (run/'marker.text').read_bytes()
        if case in INJECT:
            require(hashlib.sha256(route.marker.wrap(code)).hexdigest() == TEST_PAGES[case], 'wrong injected ICC page')
        else:
            route.check_field_page(code, ICC_MARKER_SHA, route=True)
        require((run/'survey.elf').read_bytes().count(code) == 1, 'wrong ICC fixture')
        result = {'sha256': {f: sha(run/f) for f in ('survey.elf', 'marker.text', 'frame.raw', 'qemu.log')}}
    observation = check_trace((run/'qemu.log').read_bytes(), case)
    rows = check_frame((run/'frame.raw').read_bytes(), case, observation)
    return {**result, 'rows': rows, 'observation': observation}


def capture(qemu, run, case):
    run.mkdir()
    page = route.marker.assemble(run, probe=True, wake=True, snapshot=True, route=True, icc=True,
                                 tcg=True, fault=INJECT.get(case))
    if case in source.RUNS:
        retry = case in pair.RETRY_RUNS
        flags = ['-DICC_TEST=1']+(['-DPAIR_TEST_STALE_KEY=1'] if retry else [])
        pair.build_guest(run, page, flags, STALE if retry else APP)
        pair.run_guest(qemu, run, case, source.terminal, source_acpi=source.RUNS[case], trace=TRACE)
    else:
        route.link_fixture(run, ['-DDENALI_TIMER_TC_ENTRY=1', *(f'-DDENALI_TIMER_TC_{f}=1' for f in CASES[case][0])])
        hz = 20000000 if case == 'context' else 19200000
        route.capture_frame(qemu, run, lambda r: struct.unpack_from('<I', r, 15*route.STRIDE+79*4)[0] != 0,
                            cpu=f'cortex-a710,cntfrq={hz}', smp='1', two_state=case == 'two-state', trace=TRACE)
    return inspect(run, case)


def report(work):
    require(work.parent == ROOT/'build' and work.name.startswith('timer-icc-tcg-') and
            work.stat().st_uid == os.geteuid() and work.stat().st_mode & 0o777 == 0o700, 'private ICC capture')
    cases = {case: inspect(work/case, case) for case in CASES}
    for case in REPEATS:
        require(inspect(work/(case+'-repeat'), case) == cases[case], 'ICC repeat drift: '+case)
    return {'qemu_sha256': pair.QEMU_SHA, 'field_sha256': ICC_MARKER_SHA, 'cases': cases,
            'headers': {s: sha(ROOT/'probe'/s) for s in ('timer_icc_check.inc', 'timer_preflight.inc',
                                                        'denali_timer_gtdt.h', 'denali_marker_gate.c')},
            'efi': {name: inspect(work/name, name) for name in source.RUNS}}


PREFLIGHT_SHA = '48ebe4e58537e5f7d3b95aab4f954cacb659403d75acfff35e80c6c31e751bec'


def matches_capture(actual, original, *, bpr=False, echo=False):
    # Keep historical manifests immutable. For a newer shared header, peel
    # off only the pinned inactive alternative(s), rehash each predecessor
    # and still require exact equality of every other capture field.
    key = 'timer_preflight.inc'
    if actual['headers'][key] != original['headers'][key]:
        source = (ROOT/'probe'/key).read_bytes()
        if hashlib.sha256(source).hexdigest() != PREFLIGHT_SHA or actual['headers'][key] != PREFLIGHT_SHA:
            return False
        prefix, block = source.split(b'#ifdef DENALI_TIMER_IIDR\n')
        prior, suffix = block.split(b'#else\n', 1)[1].split(b'#endif\n', 1)
        if not (hashlib.sha256(prefix+prior+suffix).hexdigest() == original['headers'][key] ==
                '979c4eaff5fbd7e5e61865cbb5b74a30a4b8aa0a9952c99a0ccfa9a8efae12c4'):
            return False
        original = original | {'headers': original['headers'] | {key: PREFLIGHT_SHA}}
    key = 'timer_icc_check.inc'
    if echo or actual['headers'][key] == original['headers'][key]:
        return actual == original
    source = (ROOT/'probe'/key).read_bytes()
    if hashlib.sha256(source).hexdigest() != actual['headers'][key]:
        return False

    def without(data, flag):
        prefix, block = data.split(b'#ifdef DENALI_TIMER_'+flag+b'\n')
        legacy, suffix = block.split(b'#else\n', 1)[1].split(b'#endif\n', 1)
        return prefix+legacy+suffix

    if actual['headers'][key] == '8bd8844ed7bb05b7e7919fc1c2eb04fcd891cf4afef8e6aae310cec78bac5105':
        source = without(source, b'ECHO')
    if hashlib.sha256(source).hexdigest() != 'f28a2c74e1d2803aebd3d3d1b5da33160199019bb11c7f3e1160349d168ce172':
        return False
    if not bpr:
        source = without(source, b'BPR')
        if hashlib.sha256(source).hexdigest() != 'f386fa007d9874e0057d46477ea8e20368480a527175fc556d73c304cfe96b79':
            return False
    return (hashlib.sha256(source).hexdigest() == original['headers'][key] and
            actual == original | {'headers': original['headers'] | {key: actual['headers'][key]}})


def verify_capture(work):
    require(matches_capture(report(work), json.loads((work/'verified.json').read_text())), 'ICC capture drift')


def main():
    qemu, _ = pair.firmware()
    require(os.geteuid() and sha(qemu) == pair.QEMU_SHA, 'pinned QEMU and non-root required')
    os.umask(0o077)
    work = Path(tempfile.mkdtemp(prefix='timer-icc-tcg-', dir=ROOT/'build'))
    print(work, flush=True)
    cases = {case: capture(qemu, work/case, case) for case in CASES}
    print('Diskless:', len(cases), flush=True)
    for case in REPEATS:
        require(capture(qemu, work/(case+'-repeat'), case) == cases[case], 'ICC repeat drift: '+case)
    for name in source.RUNS:
        item = capture(qemu, work/name, name)
        print(name, item.get('attempt', item.get('result')), flush=True)
    (work/'verified.json').write_text(json.dumps(report(work), indent=2)+'\n')
    verify_capture(work)
    print('Verified diskless controls, repeats and five virt EFI boots; no hardware run.')


if __name__ == '__main__':
    main()
