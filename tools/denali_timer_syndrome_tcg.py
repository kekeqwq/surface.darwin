"""Report the local ICC exception site and ESR without retrying any access."""
import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

import denali_timer_icc_tcg as icc
from denali_timer_icc_tcg import pair, route, source
from marker_rehearsal import BPR_MARKER_SHA, ECHO_MARKER_SHA, ICC_MARKER_SHA, SYNDROME_MARKER_SHA
from r0 import require, sha
from sources import ROOT

APP = 'be12acca7bdcf9f11b175f3d01d0452a77335f56f66595c33c2de16a2aa1a976'
STALE = '10ed27a5abc360aee4bace72293bdd7931712603e2102a95a1a5af7b7efbbc47'
TEST_PAGES = {'fault': 'ed954e5b71a14bf87a584cdaab94955cefd8369bd0839028ac42b59bd7658648',
              'no-gic': '18466926aa69443e15faa77dad655d87ef67df66053c1ed3a8c0108dad517830',
              'no-sre': '6500f4b4f6c6789fcf9cfbd48b4f6bff1b3da369f764cb7fef545139101fa2ec',
              'partial': '9386c899f013a2376eb3d4ec6a64099bb173563f507e3ee8657b7a8194d562e9'}
BPR_APP = '6410940cd177c2326bcca5271f019f0899300b2718be61a9779a99438d86d165'
BPR_STALE = 'b3c8b97e3d63f9e28249bec9e3c709d4143d84ead6421d6166243649c53c4211'
BPR_PAGES = {'fault': '9a5065473bf3a616a595881f0b81c5a775ded65fb14403b741c72e6a4cbbe805',
             'no-gic': 'dd56897ae37d70d1d461ad1c5852edecf196865573a5e79cb9c252e3392e06b6',
             'no-sre': '8f2ac8bbd0671d9fe737c685bc8fce1b98ee4a7d53a89d933e09155ef8801927',
             'partial': '9b79135ab9be134e858303d49977bdfc37c6f132ed10949093500cfcb2018ffe'}
ECHO_APP = 'dbe3cb0128ca58bcad68fba2eb92ce9cb09ed49e4c505ec7caf8a8402712a55f'
ECHO_STALE = 'b9c9e788a565052712bf43b29bd3a384543de4a14dbc96d46aed8b033d603f3d'
ECHO_PAGES = {'fault': '0cbf3e34b3bdd482a5ec0f855fd891ffe1caac2e647652f61206ffd09aed2605',
              'no-gic': '6e003c40c8eae91ee48f229f5243cb82d4b7fe5a8962d2eb291ee9d93212f4e6',
              'no-sre': '0ebdaf706a2b8485097d9755e15c006f1726741969fd91a1acfe456675ba306e',
              'partial': 'f2b3152fb23bb4024a47ac33bbbcf8dd38a4f8c88cf2157bbceceecb2d65ef35'}
START, END = 0x3e4, 0x430  # marker.text, excluding the Mach-O prefix
READS = (0, 16, 28, 40, 52, 64)
ADDS = tuple(x+8 for x in READS)
# Diskless fixtures only: at each instruction in the range, fault instead
# of executing it. Three different exception classes at the last MRS site.
INJECT = {f'udf-{i:02x}': (i, 0, 0x02000000) for i in range(0, END-START, 4)}
INJECT.update({'brk-40': (64, 0xd4200000 | (0x5a37 << 5), 0xf2005a37),
               'align-40': (64, 0xf8401031, 0x96000021)})
CASES = (*icc.CASES, *INJECT)
REPEATS = (*icc.REPEATS, 'udf-00', 'udf-40', 'udf-44', 'udf-48', 'brk-40', 'align-40')


@dataclass(frozen=True)
class Variant:
    tag: str
    marker: str
    pages: dict
    normal: str
    stale: str


SYNDROME = Variant('syndrome', SYNDROME_MARKER_SHA, TEST_PAGES, APP, STALE)
BPR = Variant('bpr', BPR_MARKER_SHA, BPR_PAGES, BPR_APP, BPR_STALE)
ECHO = Variant('echo', ECHO_MARKER_SHA, ECHO_PAGES, ECHO_APP, ECHO_STALE)


def variant(bpr, echo):
    require(not (bpr and echo), 'mixed ICC variants')
    return ECHO if echo else BPR if bpr else SYNDROME


def decode(rows, *, bpr=False, echo=False):
    """Select the version from ARMED, not the pixels: cyan layouts coincide."""
    variant(bpr, echo)
    require(len(rows) == 3 and re.fullmatch('[GYC][01]{32}', rows[0]) and
            all(re.fullmatch('[01]{32}', r) for r in rows[1:]), 'incomplete SYNDROME frame')
    if rows[0][0] != 'C':
        return dict(icc.decode(rows, bpr=bpr, echo=echo), fault=None)
    first, esr, tail = (int(r[-32:][::-1], 2) for r in rows)
    offset, n = tail & 255, tail >> 29
    require(offset < END-START and not offset % 4 and n == sum(offset > x for x in ADDS),
            'exception offset and ICC progress disagree')
    # A packing instruction may have executed before its completion ADD.
    # Never report an uncounted field, even if it already contains data.
    gic, sre, pmr, group, ctlr = tail >> 16 & 15, tail >> 20 & 7, tail >> 8 & 255, tail >> 23 & 1, tail >> 27 & 3
    require(first & 0x1000 and (first & 4 or not first & 16) and gic in (1, 3), 'missing ICC guard')
    require(offset <= 12 or sre & 1, 'progress beyond SRE guard')
    for i, value in ((0, sre), (1, pmr), (3, group), (4, ctlr)):
        require(not value or offset >= ADDS[i], 'unwritten ICC field')
    result = {'WETMSIPA': rows[0][1:9], 'GICD_CTLR_low8': first >> 8 & 255, 'GICD_TYPER_low16': first >> 16,
            'PPI27_priority': None, 'PFR0_GIC': gic, 'PPI27_group_bit': tail >> 24 & 1,
            'GICD_RWP': tail >> 25 & 1, 'GICR_RWP': tail >> 26 & 1, 'completed': n,
            'ICC': {'SRE_low3': sre if n >= 1 else None, 'PMR': pmr if n >= 2 else None, 'RPR': None,
                    'IGRPEN1': group if n >= 4 else None, 'CTLR_low2': ctlr if n >= 5 else None, 'HPPIR1': None},
            'fault': {'elr_offset': offset, 'marker_text_offset': START+offset, 'esr_low32': esr,
                      'EC': esr >> 26, 'IL': esr >> 25 & 1, 'ISS': esr & 0x1ffffff}}
    if bpr or echo:
        del result['ICC']['HPPIR1']
        result['ICC']['CTLR_low21'] = None
        if echo:
            result['ICC'].update(CTLR_repeat_low3=None, CTLR_low3_equal=None)
        else:
            result['ICC']['BPR1'] = None
    return result


def check_field_delta(old, new):
    """Only the exception path differs, including both same-EL sync vectors."""
    require(hashlib.sha256(old).hexdigest() == ICC_MARKER_SHA and
            hashlib.sha256(new).hexdigest() == SYNDROME_MARKER_SHA, 'wrong ICC page pair')
    changed = [i-512 for i in range(0, 4096, 4) if old[i:i+4] != new[i:i+4]]
    require(changed == [*range(0x480, 0x4c0, 4), 0x600, 0x800] and not any(old[0x680:0x6c0]),
            'normal ICC path changed')
    code = new[512:]
    require(all(struct.unpack_from('<I', code, pc)[0] == 0x14000000 | (((0x480-pc)//4) & 0x3ffffff)
                for pc in (0x600, 0x800)), 'wrong synchronous target')
    require([struct.unpack_from('<I', code, START+x)[0] for x in READS] ==
            [0xd538cca2, 0xd5384602, 0xd538cb62, 0xd538cce2, 0xd538cc82, 0xd538cc42] and
            all(struct.unpack_from('<I', code, START+x)[0] == 0x0b060084 for x in ADDS), 'wrong MRS or progress sites')


def check_bpr_page(page):
    require(hashlib.sha256(page).hexdigest() == BPR_MARKER_SHA, 'unexpected BPR page')
    code = page[512:]
    require([struct.unpack_from('<I', code, START+x)[0] for x in READS] ==
            [0xd538cca2, 0xd5384602, 0xd538cb62, 0xd538cce2, 0xd538cc82, 0xd538cc63] and
            all(struct.unpack_from('<I', code, pc)[0] == 0x14000000 | (((0x488-pc)//4) & 0x3ffffff)
                for pc in (0x600, 0x800)), 'wrong BPR MRS or synchronous target')
    require(struct.unpack_from('<4I', code, START+64) == (0xd538cc63, 0x330b0864, 0x0b060084, 0x33005044)
            and all(struct.unpack_from('<I', code, START+x)[0] == 0x0b060084 for x in ADDS),
            'wrong BPR1/CTLR sites')
    # Check all Rt variants. Neither pending-priority reads nor ACKs are used.
    forbidden = {0xd538cc40, 0xd538cc00, 0xd538c840, 0xd538c800}
    require(not any((word & ~31) in forbidden for word, in struct.iter_unpack('<I', code)),
            'unexpected HPPIR or IAR in BPR')


def check_echo_delta(old, new):
    """Change only MRS op2 from 3 to 4, with the destination still X3."""
    check_bpr_page(old)
    pc = 512 + START + READS[-1]
    require(hashlib.sha256(new).hexdigest() == ECHO_MARKER_SHA and
            new == old[:pc] + b'\x83' + old[pc+1:] and
            struct.unpack_from('<I', new, pc)[0] == 0xd538cc83, 'not the one-byte CTLR repeat control')


def check_driver_delta(previous, current, old_page, new_page, *, bpr=False, echo=False):
    from marker_live import BPR_LINE, ECHO_LINE, ICC_LINE, SYNDROME_LINE
    mode = variant(bpr, echo)
    if mode == ECHO:
        check_echo_delta(old_page, new_page)
        labels = (BPR_LINE, ECHO_LINE)
    elif mode == BPR:
        require(hashlib.sha256(old_page).hexdigest() == SYNDROME_MARKER_SHA, 'wrong prior SYNDROME page')
        check_bpr_page(new_page)
        labels = (SYNDROME_LINE, BPR_LINE)
    else:
        check_field_delta(old_page, new_page)
        labels = (ICC_LINE, SYNDROME_LINE)
    old, new = (label.encode('utf-16le') for label in labels)
    require(len(old) == len(new) and current.count(new_page) == current.count(new) == 1 and
            current.replace(new_page, old_page).replace(new, old) == previous,
            'driver differs outside expected page and ARMED label')


def injected(code, case, *, bpr=False, echo=False):
    # Only accept the exact virtual page. No EFI application or field page
    # uses this path. The unmodified marker.text is retained alongside the ELF.
    route.check_field_page(code, variant(bpr, echo).marker, route=True)
    offset, insn, _ = INJECT[case]
    i = START+offset
    require(code[i:i+4] != struct.pack('<I', insn), 'ineffective control')
    return code[:i]+struct.pack('<I', insn)+code[i+4:]


def check_fault(raw, data, case, *, bpr=False, echo=False):
    offset, _, esr = INJECT[case] if case in INJECT else (28, None, 0x96000021)
    flags, bits = icc.CASES['partial']
    before = icc.setup(flags)+icc.prefix(bits, 0x50, 1 << 27)+icc.redist(0, 2)+icc.redist(0x10418, 0x80402010)
    # Each prior MRS with a tracepoint must have executed exactly once,
    # including the sixth read for the two post-MRS arithmetic controls.
    last = ('CTLR', 0x8c00) if echo else ('BPR1', 3) if bpr else ('HPPIR1', 1023)
    events = [('PMR', 0xd0), ('RPR', 255), ('IGRPEN1', 1), ('CTLR', 0x8c00), last]
    require(data == before+b''.join(icc.icc(*event) for pos, event in zip(READS[1:], events) if pos < offset),
            'unexpected ICC exception trace or retry')
    rows = icc.read_rows(raw, 'C')
    # Independent expected packing. SRE, PMR and group can be present one
    # instruction before the count distinguishes them as completed.
    n = sum(i < offset for i in (8, 24, 36, 48, 60, 72))
    tail = (n << 29) | 0x1010000 | offset
    if offset >= 8:
        tail |= 0x700000
    if offset >= 24:
        tail |= 0xd000
    if offset >= 48:
        tail |= 0x800000
    require([int(r[-32:][::-1], 2) for r in rows] == [0x85054, esr, tail], 'wrong syndrome, PC or flags')
    result = decode(rows, bpr=bpr, echo=echo)
    last_field = 'CTLR_repeat_low3' if echo else last[0]
    require(result['completed'] == n and result['fault']['esr_low32'] == esr and
            result['fault']['elr_offset'] == offset and result['ICC'][last_field] is None,
            'wrong ICC exception decode')
    return rows, result


def app_digest(case, bpr=False, *, echo=False):
    mode = variant(bpr, echo)
    return mode.stale if case in pair.RETRY_RUNS else mode.normal


def inspect(run, case, *, bpr=False, echo=False):
    mode = variant(bpr, echo)
    opts = dict(bpr=bpr, echo=echo)
    if case in source.RUNS:
        # Unmodified independent ICC test harness, new page and app digests.
        result = source.survey_files(run, case, app_digest(case, **opts), b'ICC', 0, mode.marker)
        if case == pair.EFI_REFUSE:
            return result
        case = 'efi'
    else:
        files = ['marker.text', 'survey.elf', 'frame.raw', 'qemu.log']
        code = (run/'marker.text').read_bytes()
        if case in mode.pages:
            require(hashlib.sha256(route.marker.wrap(code)).hexdigest() == mode.pages[case], 'wrong syndrome fixture')
        elif case in INJECT:
            code = injected(code, case, **opts)
            files.append('injected.text')
            require(code == (run/'injected.text').read_bytes(), 'wrong exception control bytes')
        else:
            route.check_field_page(code, mode.marker, route=True)
        require((run/'survey.elf').read_bytes().count(code) == 1, 'wrong SYNDROME ELF')
        result = {'sha256': {f: sha(run/f) for f in files}}
    raw, data = (run/'frame.raw').read_bytes(), (run/'qemu.log').read_bytes()
    if case in INJECT or case == 'partial':
        rows, obs = check_fault(raw, data, case, **opts)
    else:
        expected = icc.check_trace(data, case, **opts)
        rows = icc.check_frame(raw, case, expected, **opts)
        obs = decode(rows, **opts) if rows else None
    return {**result, 'rows': rows, 'observation': obs}


def install_fixture(run, code):
    """Replace only a diskless control's code, keeping marker.text intact."""
    (run/'injected.text').write_bytes(code)
    subprocess.run([route.efi.LLVM/'llvm-objcopy', '--update-section=.text=injected.text',
                    'marker.o', 'fixture.o'], cwd=run, check=True, timeout=10)
    (run/'fixture.o').replace(run/'marker.o')


def capture(qemu, run, case, *, bpr=False, echo=False):
    mode = variant(bpr, echo)
    opts = dict(bpr=bpr, echo=echo)
    run.mkdir()
    page = route.marker.assemble(run, probe=True, wake=True, snapshot=True, route=True, icc=True,
                                 syndrome=True, tcg=True, fault=icc.INJECT.get(case), **opts)
    if case in source.RUNS:
        retry = case in pair.RETRY_RUNS
        flags = ['-DICC_TEST=1']+(['-DPAIR_TEST_STALE_KEY=1'] if retry else [])
        pair.build_guest(run, page, flags, app_digest(case, **opts))
        pair.run_guest(qemu, run, case, source.terminal, source_acpi=source.RUNS[case], trace=icc.TRACE)
    else:
        if case in INJECT:
            install_fixture(run, injected((run/'marker.text').read_bytes(), case, **opts))
        flags = icc.CASES['partial' if case in INJECT else case][0]
        if (bpr or echo) and case == 'priority':
            flags = (*flags, mode.tag.upper())
        route.link_fixture(run, ['-DDENALI_TIMER_TC_ENTRY=1', *(f'-DDENALI_TIMER_TC_{f}=1' for f in flags)])
        hz = 20000000 if case == 'context' else 19200000
        route.capture_frame(qemu, run, lambda r: struct.unpack_from('<I', r, 15*route.STRIDE+79*4)[0] != 0,
                            cpu=f'cortex-a710,cntfrq={hz}', smp='1', two_state=case == 'two-state', trace=icc.TRACE)
    return inspect(run, case, **opts)


def report(work, *, bpr=False, echo=False):
    mode = variant(bpr, echo)
    opts = dict(bpr=bpr, echo=echo)
    prefix = f'timer-{mode.tag}-tcg-'
    require(work.parent == ROOT/'build' and work.name.startswith(prefix) and
            work.stat().st_uid == os.geteuid() and work.stat().st_mode & 0o777 == 0o700, 'private SYNDROME capture')
    cases = {case: inspect(work/case, case, **opts) for case in CASES}
    for case in REPEATS:
        require(inspect(work/(case+'-repeat'), case, **opts) == cases[case], 'ICC repeat drift: '+case)
    return {'qemu_sha256': pair.QEMU_SHA, 'field_sha256': mode.marker, 'cases': cases,
            'headers': {s: sha(ROOT/'probe'/s) for s in ('timer_syndrome.inc', 'timer_icc_check.inc',
                                                        'timer_preflight.inc', 'denali_timer_gtdt.h', 'denali_marker_gate.c')},
            'efi': {name: inspect(work/name, name, **opts) for name in source.RUNS}}


def verify_capture(work, *, bpr=False, echo=False):
    actual, original = report(work, bpr=bpr, echo=echo), json.loads((work/'verified.json').read_text())
    require(icc.matches_capture(actual, original, bpr=bpr, echo=echo), 'ICC variant capture drift')


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    choice = parser.add_mutually_exclusive_group()
    choice.add_argument('--bpr', action='store_true', help='use the BPR1 and CTLR readback page')
    choice.add_argument('--echo', action='store_true', help='use the same-site CTLR repeat control')
    opts = vars(parser.parse_args())
    mode = variant(**opts)
    qemu, _ = pair.firmware()
    require(os.geteuid() and sha(qemu) == pair.QEMU_SHA, 'pinned QEMU and non-root required')
    os.umask(0o077)
    work = Path(tempfile.mkdtemp(prefix=f'timer-{mode.tag}-tcg-', dir=ROOT/'build'))
    print(work, flush=True)
    cases = {case: capture(qemu, work/case, case, **opts) for case in CASES}
    print('Diskless controls:', len(cases), flush=True)
    for case in REPEATS:
        require(capture(qemu, work/(case+'-repeat'), case, **opts) == cases[case], 'SYNDROME repeat drift: '+case)
    print('Repeated controls:', len(REPEATS), flush=True)
    for name in source.RUNS:
        item = capture(qemu, work/name, name, **opts)
        print(name, item.get('attempt', item.get('result')), flush=True)
    with (work/'verified.json').open('x') as f:
        json.dump(report(work, **opts), f, indent=2)
        f.write('\n')
    verify_capture(work, **opts)
    print('Verified local exception controls, full frames and virt EFI boots; no Surface execution.')


if __name__ == '__main__':
    main()
