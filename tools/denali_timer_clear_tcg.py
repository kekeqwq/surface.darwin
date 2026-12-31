"""Diskless GICv3 W1C controls. Compare CPU0 MMIO traces, not just terminal colors."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import tempfile

import denali_handoff_marker as marker
from denali_gic_survey_tcg import capture_frame, link_fixture
from denali_smp_virt import QEMU_SHA
from denali_timer_marker_tcg import EVENTS
from denali_timer_preflight_tcg import STATES, terminal, verify_frame, verify_trace
from lease import firmware
from marker_rehearsal import CLEAR_MARKER_SHA, CLEAR_ACTIVE_MARKER_SHA
from r0 import require, sha
from sources import ROOT

# Give refusals actual state to protect. The wrapper seeds it before writing CNTV_CTL.
CASES = {
    'quiescent': (), 'waker': ('waker',),
    'pending': ('pending',), 'active': ('active',), 'both': ('pending', 'active'),
    'wake-both': ('waker', 'pending', 'active'),
    'context': ('context', 'waker', 'pending', 'active'),
    'enabled': ('enabled', 'pending', 'active'),
    'edge': ('pending', 'active', 'edge'), 'cntv': ('pending', 'active', 'cntv'),
}
REPEAT = ('wake-both', 'enabled')
PPI = 1 << 27
WAKER, ENABLE, PENDING, ACTIVE, CONFIG = 0x14, 0x10100, 0x10200, 0x10300, 0x10c04
CLEAR_PENDING, CLEAR_ACTIVE = 0x10280, 0x10380
MMIO = re.compile(rb'gicv3_redist_(read|write) GICv3 redistributor 0x0 \1: offset (0x[0-9a-f]+) '
                  rb'data (0x[0-9a-f]+) size ([48]) secure ([01])')


def accesses(data, *, secure=False):
    result = []
    for line in data.splitlines():
        if not line.startswith(b'gicv3_redist_'):
            continue
        match = MMIO.fullmatch(line)
        require(match, f'unexpected redistributor access: {line!r}')
        direction, address, value, size, access_state = match.groups()
        require(int(access_state) == int(secure), 'unexpected redistributor security state')
        address = int(address, 16)
        require(int(size) == (8 if address == 8 else 4), 'wrong redistributor access width')
        result.append((direction.decode(), address, int(value, 16)))
    return result


def check_trace(data, case, clear_active):
    """Require the complete register sequence including the final, independent resample."""
    flags = CASES[case]
    verify_trace(data, case)
    before, split, after = data.partition(b'arm_gt_ctl_write gt_ctl_write: timer 1 value ')
    require(split and b'arm_gt_cval_write' in before, 'missing fixture boundary')
    wake = [('read', WAKER, 6), ('write', WAKER, 4), ('read', WAKER, 0)]
    setup = [] if 'waker' in flags else wake.copy()
    for name, addr, value in (('enabled', ENABLE, PPI), ('pending', PENDING, PPI),
                              ('active', ACTIVE, PPI), ('edge', CONFIG, 1 << 23)):
        if name in flags:
            setup.append(('write', addr, value))
    require(accesses(before) == setup, f'{case}: wrong fixture state')
    expected = [('read', 8, 0x1000011)]  # GICR_TYPER, pinned single-CPU virt
    if case != 'context':
        expected += wake if 'waker' in flags else [('read', WAKER, 0)]
        expected.append(('read', ENABLE, PPI if case == 'enabled' else 0))
        if case != 'enabled':
            expected.append(('read', CONFIG, 1 << 23 if case == 'edge' else 0))
    result = case if case in ('context', 'enabled', 'edge', 'cntv') else 'quiescent'
    pending = active = False
    if result == 'quiescent':
        pending, active = 'pending' in flags, clear_active and 'active' in flags
        expected.append(('read', PENDING, PPI if pending else 0))
        if pending:
            expected += [('write', CLEAR_PENDING, PPI), ('read', PENDING, 0)]
        if clear_active:
            expected.append(('read', ACTIVE, PPI if active else 0))
            if active:
                expected += [('write', CLEAR_ACTIVE, PPI), ('read', ACTIVE, 0)]
        expected += [('read', ENABLE, 0), ('read', PENDING, 0)]
        if not clear_active and 'active' in flags:
            expected.append(('read', ACTIVE, PPI))
            result = 'active'
        else:
            expected += [('read', ACTIVE, 0), ('read', CONFIG, 0)]
    actual = accesses(after)
    require(actual == expected, f'{case}: unexpected CPU0 MMIO sequence: {actual!r}')
    return result, (pending, active)


def check_field_page(code, expected, *, route=False, pair=False):
    # Only boot_args, base, FB, GICR (except PAIR) and ROUTE's GICD may differ.
    require(not (route and pair), 'unexpected mixed marker')
    page = marker.wrap(code)
    if route:
        old = bytes.fromhex('0300a1d2')  # mov x3, #0x08000000
        require(page.count(old) == 1, 'missing or ambiguous virtual distributor')
        page = page.replace(old, bytes.fromhex('03e0a2d2'))  # mov x3, #0x17000000
    relocations = [(struct.pack('<Q', 0x41008000), struct.pack('<Q', 0x880008000)),
                   (struct.pack('<Q', 0x41004000), struct.pack('<Q', 0x880004000)),
                   (bytes.fromhex('0b40a8d2'), bytes.fromhex('0b90bcd2'))]  # mov x11, #FB
    if not pair:
        relocations.append((bytes.fromhex('4001a1d2'), bytes.fromhex('00e1a2d2')))  # mov x0, #GICR
    for old, new in relocations:
        require(page.count(old) == 1, 'missing or ambiguous virtual address')
        page = page.replace(old, new)
    require(hashlib.sha256(page).hexdigest() == expected, 'TCG code differs from reviewed field page')


def check_payload(code, clear_active):
    check_field_page(code, CLEAR_ACTIVE_MARKER_SHA if clear_active else CLEAR_MARKER_SHA)


def inspect(run, case, clear_active):
    code = (run/'marker.text').read_bytes()
    check_payload(code, clear_active)
    require((run/'survey.elf').read_bytes().count(code) == 1, 'wrong linked marker')
    state, clears = check_trace((run/'qemu.log').read_bytes(), case, clear_active)
    verify_frame((run/'frame.raw').read_bytes(), state, clears=clears if clear_active else None)
    return {'state': state, 'pending_store': clears[0], 'active_store': clears[1],
            'elf_sha256': sha(run/'survey.elf'), 'frame_sha256': sha(run/'frame.raw'),
            'trace_sha256': sha(run/'qemu.log')}


def verify_capture(work, *, clear_active):
    prefix = 'timer-clear-active-tcg-' if clear_active else 'timer-clear-tcg-'
    require(work.parent == ROOT/'build' and work.name.startswith(prefix) and
            work.stat().st_uid == os.geteuid() and work.stat().st_mode & 0o777 == 0o700,
            'expected a private clear capture')
    report = json.loads((work/'verified.json').read_text())
    require(report.get('qemu_sha256') == QEMU_SHA and report.get('clear_active') is clear_active and
            set(report.get('cases', {})) == set(CASES), 'missing or obsolete clear controls')
    for case, record in report['cases'].items():
        require(inspect(work/case, case, clear_active) == record, f'{case}: evidence drift')
        if case in REPEAT:
            require(inspect(work/(case+'-repeat'), case, clear_active) == record, f'{case}: repeat drift')


def capture(qemu, dest, case, clear_active):
    dest.mkdir()
    marker.assemble(dest, probe=True, wake=True, clear=True, clear_active=clear_active, tcg=True)
    defines = ['-DDENALI_TIMER_TC_ENTRY=1'] + [f'-D{STATES[s][1]}=1' for s in CASES[case] if STATES[s][1]]
    link_fixture(dest, defines)
    hz = 20000000 if case == 'context' else 19200000
    capture_frame(qemu, dest, terminal, cpu=f'cortex-a710,cntfrq={hz}', smp='1',
                  trace=EVENTS + ('gicv3_redist_read', 'gicv3_redist_write'))
    return inspect(dest, case, clear_active)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--clear-active', action='store_true', help='test both W1C registers and both witness tiles')
    active = parser.parse_args().clear_active
    qemu, _ = firmware()
    require(os.geteuid() != 0 and sha(qemu) == QEMU_SHA, 'non-root and pinned QEMU required')
    os.umask(0o077)
    prefix = 'timer-clear-active-tcg-' if active else 'timer-clear-tcg-'
    work = Path(tempfile.mkdtemp(prefix=prefix, dir=ROOT/'build'))
    print(work, flush=True)
    results = {name: capture(qemu, work/name, name, active) for name in CASES}
    for name in REPEAT:
        require(capture(qemu, work/(name+'-repeat'), name, active) == results[name], f'{name}: repeat mismatch')
    report = {'qemu_sha256': QEMU_SHA, 'clear_active': active, 'cases': results}
    (work/'verified.json').write_text(json.dumps(report, indent=2)+'\n')
    verify_capture(work, clear_active=active)
    for name, record in results.items():
        print(name, record['state'], 'P', int(record['pending_store']), 'A', int(record['active_store']))


if __name__ == '__main__':
    main()
