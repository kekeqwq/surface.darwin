"""Two read-only GIC component IDs after the CPU0 snapshot. QEMU and local files only."""
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import tempfile

import denali_timer_icc_tcg as icc
import denali_timer_pair_tcg as pair
import denali_timer_route_tcg as route
from denali_timer_snapshot_tcg import check_snapshot_io
import denali_timer_source_tcg as source
from denali_timer_syndrome_tcg import install_fixture
from marker_live import ECHO_LINE, ICC_INTRO, IIDR_INTRO, IIDR_LINE
from marker_rehearsal import ECHO_MARKER_SHA, IIDR_MARKER_SHA, ROUTE_MARKER_SHA
from r0 import require, sha
from sources import ROOT

APP = '6e0ce8c5b7c7983179d57ba5c0f021887c58cc3ae87de571fe8cb4d19abf85f4'
STALE = '221ebe40e4fc1546cc8c72ffd6b36e62278eb9702ce8da88078809de5669ab36'
LOADS = (0xb9400865, 0xb9400404)  # ldr w5,[x3,#8]; ldr w4,[x0,#4]
IDS = (0x43b, 0x43b)  # pinned virt only; never used by decode()
# UDF at each access, then after both loads: no partial data should appear.
FAULTS = {'fault-d': 0x350, 'fault-r': 0x354, 'fault-after': 0x358}
# QEMU returns identical IDs. Substitute MOVZs in diskless controls ONLY to
# prove ordering/width independently of the trace for the actual loads.
PATTERNS = {'high-d': (0xa5070000, 0xb642), 'high-r': (0x3123, 0x7c0d0000), 'zero': (0, 0)}
CASES = {k: v for k, v in route.CASES.items() if k != 'fault'}
CASES.update(dict.fromkeys((*FAULTS, *PATTERNS), route.CASES['due']))
REPEATS = ('due', 'sticky', 'matrix', 'two-state', *FAULTS, *PATTERNS)


def fields(raw):
    # Retain all bits, including surprising/reserved values. An ID is not a
    # proof of the underlying physical device, its quirks or a CPU interface.
    return {'raw': raw, 'Implementer': raw & 0xfff, 'Revision': raw >> 12 & 15,
            'Variant': raw >> 16 & 15, 'bits_23_20': raw >> 20 & 15, 'ProductID': raw >> 24}


def decode(rows):
    """For a separately identified IIDR screen, white=1, bit zero at left."""
    require(len(rows) == 3 and re.fullmatch('G[01]{32}', rows[0]) and
            all(re.fullmatch('[01]{32}', r) for r in rows[1:]), 'incomplete IIDR survey')
    first, dist, redist = (int(r[-32:][::-1], 2) for r in rows)
    require(first & 4 or not first & 16, 'invalid ISTATUS when disabled')
    return {'WETMSIPA': rows[0][1:9], 'GICD_CTLR_low8': first >> 8 & 255, 'GICD_TYPER_low16': first >> 16,
            'GICD_IIDR': fields(dist), 'GICR_IIDR': fields(redist)}


def check_page(page):
    # Reconstruct the reviewed ROUTE page by restoring its three original
    # instructions. Everything else, including both vectors, must match.
    offset = 512 + 0x34c
    original = struct.pack('<3I', 0xb9408022, 0x33107c44, 0xd2a2e003)
    require(hashlib.sha256(page).hexdigest() == IIDR_MARKER_SHA and
            struct.unpack_from('<3I', page, offset) == (0xd2a2e003, *LOADS) and
            hashlib.sha256(page[:offset]+original+page[offset+12:]).hexdigest() == ROUTE_MARKER_SHA,
            'unexpected IIDR page or delta from ROUTE')


def check_driver_delta(previous, current, old_page, new_page):
    check_page(new_page)
    require(hashlib.sha256(old_page).hexdigest() == ECHO_MARKER_SHA, 'wrong ECHO input')
    for old, new in ((old_page, new_page), (ICC_INTRO.encode('utf-16le'), IIDR_INTRO.encode('utf-16le')),
                     (ECHO_LINE.encode('utf-16le'), IIDR_LINE.encode('utf-16le'))):
        require(len(old) == len(new) and current.count(new) == previous.count(old) == 1, 'mixed survey bindings')
        current = current.replace(new, old)
    require(current == previous, 'driver differs outside page and two console labels')


def injected(code, case):
    route.check_field_page(code, IIDR_MARKER_SHA, route=True)
    if case in FAULTS:
        pc = FAULTS[case]
        return code[:pc]+bytes(4)+code[pc+4:]
    d, r = PATTERNS[case]

    def movz(reg, value):
        hi = int(value > 0xffff)
        require(not hi or not (value & 0xffff), 'invalid MOVZ test pattern')
        return 0x52800000 | (hi << 21) | ((value >> (16*hi)) << 5) | reg

    return code[:0x350]+struct.pack('<II', movz(5, d), movz(4, r))+code[0x358:]


def check_trace(data, case):
    firmware = case in source.RUNS
    flags, bits = ((), '10000000') if firmware else CASES[case]
    two_state = 'TWO_STATE' in flags
    ctlr, typer = (0x10, 0x37a0408) if two_state else (0x50, 0x37a0008)
    ids = icc.dist(8, IDS[0]), icc.redist(4, IDS[1])
    if case in FAULTS:
        tail = b''.join(ids[:(FAULTS[case]-0x350)//4])
    elif bits is None:
        tail = b''
    else:
        tail = (b'' if case in PATTERNS else b''.join(ids)) + icc.dist(0, ctlr) + icc.dist(4, typer)
    require(data.endswith(tail), 'wrong IIDR, CTLR or TYPER tail')
    body = data.removesuffix(tail)
    if firmware:
        # The two writes are by virt firmware, before the marker. Match all
        # twelve marker transactions from GICR_TYPER through GICD_TYPER.
        end = icc.icc('IGRPEN1', 0, 'write')+icc.dist(0, 0, 'write')
        prefix = icc.redist(8, 0x1000011)+icc.wake()+b''.join(icc.redist(o, 0) for o in
                                                             (0x10c04, 0x10100, 0x10200, 0x10300))
        require(body.count(end) == 1 and body.endswith(end+prefix), 'unexpected post-firmware I/O')
    else:
        check_snapshot_io(body, flags, bits, group_read=False, iidr=True)
    if bits is None or case in FAULTS:
        return None
    first = int(bits[::-1], 2) | ctlr << 8 | (typer & 0xffff) << 16
    return first, *PATTERNS.get(case, IDS)


def inspect(run, case):
    if case in source.RUNS:
        digest = STALE if case in pair.RETRY_RUNS else APP
        result = source.survey_files(run, case, digest, b'IIDR', 0, IIDR_MARKER_SHA)
        if case == pair.EFI_REFUSE:
            return result
    else:
        files = ['marker.text', 'survey.elf', 'qemu.log', 'frame.raw']
        code = (run/'marker.text').read_bytes()
        if case in FAULTS or case in PATTERNS:
            code = injected(code, case)
            files.append('injected.text')
            require((run/'injected.text').read_bytes() == code, 'wrong diskless control')
        else:
            route.check_field_page(code, IIDR_MARKER_SHA, route=True)
        require((run/'survey.elf').read_bytes().count(code) == 1, 'wrong IIDR ELF')
        result = {'sha256': {name: sha(run/name) for name in files}}
    words = check_trace((run/'qemu.log').read_bytes(), case)
    raw = (run/'frame.raw').read_bytes()
    if words is None:
        route.verify_tiles(raw, 0xff909090 if case == 'context' else 0xff00a0a0)
        return {**result, 'rows': None, 'observation': None}
    rows = icc.read_rows(raw, 'G')
    require(tuple(int(row[-32:][::-1], 2) for row in rows) == words, 'IIDR trace and pixels differ')
    return {**result, 'rows': rows, 'observation': decode(rows)}


def capture(qemu, run, case):
    run.mkdir()
    page = route.marker.assemble(run, probe=True, wake=True, snapshot=True, route=True, iidr=True, tcg=True)
    if case in source.RUNS:
        retry = case in pair.RETRY_RUNS
        flags = ['-DIIDR_TEST=1'] + (['-DPAIR_TEST_STALE_KEY=1'] if retry else [])
        pair.build_guest(run, page, flags, STALE if retry else APP)
        pair.run_guest(qemu, run, case, source.terminal, source_acpi=source.RUNS[case], trace=icc.TRACE)
    else:
        if case in FAULTS or case in PATTERNS:
            install_fixture(run, injected((run/'marker.text').read_bytes(), case))
        flags, _ = CASES[case]
        route.link_fixture(run, ['-DDENALI_TIMER_TC_ENTRY=1', *(f'-DDENALI_TIMER_TC_{f}=1' for f in flags)])
        hz = 20000000 if case == 'context' else 19200000
        route.capture_frame(qemu, run, lambda r: struct.unpack_from('<I', r, 15*route.STRIDE+79*4)[0] != 0,
                            cpu=f'cortex-a710,cntfrq={hz}', smp='1', two_state=case == 'two-state', trace=icc.TRACE)
    return inspect(run, case)


def report(work):
    require(work.parent == ROOT/'build' and work.name.startswith('timer-iidr-tcg-') and
            work.stat().st_uid == os.geteuid() and work.stat().st_mode & 0o777 == 0o700, 'private IIDR capture')
    cases = {name: inspect(work/name, name) for name in CASES}
    for name in REPEATS:
        require(inspect(work/(name+'-repeat'), name) == cases[name], 'IIDR repeat drift: '+name)
    headers = {f: sha(ROOT/'probe'/f) for f in ('timer_preflight.inc', 'denali_timer_gtdt.h',
                                               'denali_marker_gate.c', 'test_timer_pair_efi.c')}
    require(headers['timer_preflight.inc'] == icc.PREFLIGHT_SHA, 'unreviewed IIDR source')
    return {'qemu_sha256': pair.QEMU_SHA, 'field_sha256': IIDR_MARKER_SHA, 'headers': headers, 'cases': cases,
            'efi': {name: inspect(work/name, name) for name in source.RUNS}}


def verify_capture(work):
    require(report(work) == json.loads((work/'verified.json').read_text()), 'IIDR capture drift')


def main():
    qemu, _ = pair.firmware()
    require(os.geteuid() and sha(qemu) == pair.QEMU_SHA, 'pinned QEMU and non-root required')
    os.umask(0o077)
    work = Path(tempfile.mkdtemp(prefix='timer-iidr-tcg-', dir=ROOT/'build'))
    print(work, flush=True)
    cases = {name: capture(qemu, work/name, name) for name in CASES}
    for name in REPEATS:
        require(capture(qemu, work/(name+'-repeat'), name) == cases[name], 'IIDR repeat drift: '+name)
    print('Diskless controls:', len(cases), 'identical repeats:', len(REPEATS), flush=True)
    for name in source.RUNS:
        item = capture(qemu, work/name, name)
        print(name, item.get('attempt', item.get('result')), flush=True)
    with (work/'verified.json').open('x') as f:
        json.dump(report(work), f, indent=2)
        f.write('\n')
    verify_capture(work)
    print('Verified IIDR traces and frames:', sha(work/'verified.json'))


if __name__ == '__main__':
    main()
