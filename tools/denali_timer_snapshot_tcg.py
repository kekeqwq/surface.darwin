"""Rehearse the CPU0 wake-and-sample probe on diskless QEMU virt. Never stage media."""
import json
import os
from pathlib import Path
import tempfile

import denali_handoff_marker as marker
from denali_gic_survey_tcg import capture_frame, link_fixture
from denali_smp_virt import QEMU_SHA
from denali_timer_clear_tcg import (ACTIVE, CONFIG, ENABLE, PENDING, PPI, WAKER,
                                    accesses, check_field_page)
from denali_timer_marker_tcg import EVENTS
from denali_timer_preflight_tcg import terminal, verify_frame
from lease import firmware
from marker_rehearsal import SNAPSHOT_MARKER_SHA
from r0 import require, sha
from sources import ROOT

# W=completed wake, E=edge, T/M/S=CNTV enable/mask/status, I/P/A=PPI enable/pending/active.
# The default fixture leaves a disabled, masked timer. S is suppressed when T=0.
CASES = {
    'idle': ((), '00010000'),
    'wake': (('WAKER',), '10010000'),
    'edge': (('EDGE',), '01010000'),
    'timer': (('CNTV',), '00100000'),
    'masked-due': (('DUE', 'MASKED'), '00111000'),
    'asserted': (('DUE',), '00101010'),
    'enabled': (('BUSY',), '00010100'),
    'pending': (('PENDING',), '00010010'),
    'active': (('ACTIVE',), '00010001'),
    'combined': (('WAKER', 'EDGE', 'CNTV', 'PENDING', 'ACTIVE'), '11100011'),
    'context': (('WAKER', 'PENDING', 'ACTIVE'), None),
}
REPEATS = ('edge', 'timer', 'asserted', 'combined')
TRACE = EVENTS + ('gicv3_redist_read', 'gicv3_redist_write', 'gicv3_redist_badread',
                  'gicv3_redist_badwrite', 'gicv3_icc_dir_write', 'arm_gt_tval_write')


def check_trace(data, case):
    check_samples(data, *CASES[case])


def check_samples(data, flags, bits, *, route=False):
    two_state = 'TWO_STATE' in flags
    if route and bits is not None:
        # Pinned virt, no distributor writes. The two consecutive reads must be last.
        ctlr, typer = (0x10, 0x37a0408) if two_state else (0x50, 0x37a0008)
        dist = b''.join(f'gicv3_dist_read GICv3 distributor read: offset {off:#x} data {v:#x} size 4 secure 0\n'.encode()
                        for off, v in ((0, ctlr), (4, typer)))
        require(data.endswith(dist), 'missing GICD_CTLR / GICD_TYPER observations')
        data = data.removesuffix(dist)
    check_snapshot_io(data, flags, bits, group_read=route)


def check_snapshot_io(data, flags, bits, *, group_read, iidr=False):
    """After stripping the verified survey tail, check all remaining I/O."""
    two_state = 'TWO_STATE' in flags
    if two_state:
        require((group_read or iidr) and flags == ('TWO_STATE', 'OTHER', 'DUE'), 'wrong two-state fixture')
    wake = [('read', WAKER, 6), ('write', WAKER, 4), ('read', WAKER, 0)]
    setup = [] if 'WAKER' in flags else wake.copy()
    for name, addr, value in (('BUSY', ENABLE, PPI), ('PENDING', PENDING, PPI),
                              ('OTHER', PENDING, 1 << 28), ('ACTIVE', ACTIVE, PPI), ('EDGE', CONFIG, 1 << 23)):
        if name in flags:
            setup.append(('write', addr, value))
    if two_state:
        # Fixture verifies Group 1NS PPI27 and Secure pending PPI28 before entering NS EL1.
        setup += [('write', 0x10080, PPI), ('read', 0x10080, PPI), ('read', PENDING, 1 << 28)]
    # Only the route test wrapper may seed the asymmetric PPI matrix.
    group, others_enabled, others_pending, others_active = 0, 0, 0, 0
    if 'MATRIX' in flags:
        require(group_read or iidr, 'matrix requires route controls')
        group, others_enabled, others_pending, others_active = 0x89210000, 0x40020000, 0x20040000, 0x10100000
        setup += [('write', 0x10080, group), ('write', ENABLE, others_enabled),
                  ('write', PENDING, others_pending), ('write', ACTIVE, others_active)]
    # The only timer stores and optional rising edge belong to the test wrapper.
    cval, ctl = 0x12345678, 2
    if 'DUE' in flags:
        cval, ctl = 0, 3 if 'MASKED' in flags else 1
    elif 'CNTV' in flags:
        cval, ctl = 0x7fffffffffffffff, 1
    boundary = (f'arm_gt_cval_write gt_cval_write: timer 1 value {cval:#x}\n'
                f'arm_gt_ctl_write gt_ctl_write: timer 1 value {ctl:#x}\n').encode()
    if 'DUE' in flags and 'MASKED' not in flags:
        boundary += b'gicv3_redist_set_irq GICv3 redistributor 0x0 interrupt 27 level changed to 1\n'
    before, found, after = data.partition(boundary)
    require(found and all(line.startswith((b'gicv3_redist_read ', b'gicv3_redist_write '))
                          for line in (before+after).splitlines()), f'{flags}: unexpected timer/IRQ event')
    require(accesses(before, secure=two_state) == setup, f'{flags}: wrong fixture')
    expected = [('read', 8, 0x1000011)]
    if bits is not None:
        w, edge, _, _, _, enabled, pending, active = map(int, bits)
        expected += wake if w else [('read', WAKER, 0)]
        pending_word = pending * PPI | ((1 << 28) if 'OTHER' in flags and not two_state else 0)
        expected += [('read', CONFIG, edge << 23), ('read', ENABLE, enabled * PPI | others_enabled),
                     ('read', PENDING, pending_word | others_pending), ('read', ACTIVE, active * PPI | others_active)]
        if group_read:
            expected.append(('read', 0x10080, group))
    require(accesses(after) == expected, f'{flags}: wrong snapshot MMIO sequence')


def inspect(run, case):
    code = (run/'marker.text').read_bytes()
    check_field_page(code, SNAPSHOT_MARKER_SHA)
    require((run/'survey.elf').read_bytes().count(code) == 1, 'wrong snapshot in guest')
    check_trace((run/'qemu.log').read_bytes(), case)
    bits = CASES[case][1]
    # Green is the completion color only; the bits can describe a busy source.
    verify_frame((run/'frame.raw').read_bytes(), 'context' if bits is None else 'quiescent', snapshot=bits)
    return {'WETMSIPA': bits, 'elf_sha256': sha(run/'survey.elf'), 'frame_sha256': sha(run/'frame.raw'),
            'trace_sha256': sha(run/'qemu.log')}


def verify_capture(work):
    require(work.parent == ROOT/'build' and work.name.startswith('timer-snapshot-tcg-') and
            work.stat().st_uid == os.geteuid() and work.stat().st_mode & 0o777 == 0o700,
            'expected a private snapshot capture')
    report = json.loads((work/'verified.json').read_text())
    require(report['qemu_sha256'] == QEMU_SHA and report['field_sha256'] == SNAPSHOT_MARKER_SHA and
            set(report['cases']) == set(CASES), 'wrong snapshot controls')
    for case, record in report['cases'].items():
        require(inspect(work/case, case) == record, f'{case}: snapshot evidence drift')
        if case in REPEATS:
            require(inspect(work/(case+'-repeat'), case) == record, f'{case}: repeat drift')


def capture(qemu, dest, case):
    dest.mkdir()
    marker.assemble(dest, probe=True, wake=True, snapshot=True, tcg=True)
    link_fixture(dest, ['-DDENALI_TIMER_TC_ENTRY=1', *(f'-DDENALI_TIMER_TC_{s}=1' for s in CASES[case][0])])
    hz = 20000000 if case == 'context' else 19200000
    capture_frame(qemu, dest, terminal, cpu=f'cortex-a710,cntfrq={hz}', smp='1', trace=TRACE)
    return inspect(dest, case)


def main():
    qemu, _ = firmware()
    require(os.geteuid() != 0 and sha(qemu) == QEMU_SHA, 'non-root and pinned QEMU required')
    os.umask(0o077)
    work = Path(tempfile.mkdtemp(prefix='timer-snapshot-tcg-', dir=ROOT/'build'))
    print(work, flush=True)
    results = {name: capture(qemu, work/name, name) for name in CASES}
    for name in REPEATS:
        require(capture(qemu, work/(name+'-repeat'), name) == results[name], f'{name}: repeat mismatch')
    report = {'qemu_sha256': QEMU_SHA, 'field_sha256': SNAPSHOT_MARKER_SHA, 'cases': results}
    (work/'verified.json').write_text(json.dumps(report, indent=2)+'\n')
    verify_capture(work)
    for name, record in results.items():
        print(name, record['WETMSIPA'])


if __name__ == '__main__':
    main()
