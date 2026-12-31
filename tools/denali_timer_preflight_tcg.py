"""Rehearse the read-only PPI27 precondition probe in diskless QEMU virt."""
import json
import os
from pathlib import Path
import re
import struct
import tempfile

import denali_handoff_marker as marker
from denali_gic_survey_tcg import STRIDE, WHITE, capture_frame, link_fixture
from denali_smp_virt import QEMU_SHA
from denali_timer_line_tcg import LINE
from lease import firmware
from r0 import require, sha

# state -> (color, fixture define or None, cntfrq)
STATES = {
    'quiescent': (0xff00ff00, None, 19200000),
    'context': (0xff909090, None, 20000000),
    'waker': (0xff0000ff, 'DENALI_TIMER_TC_WAKER', 19200000),
    'enabled': (0xffffff00, 'DENALI_TIMER_TC_BUSY', 19200000),
    'pending': (0xffff0000, 'DENALI_TIMER_TC_PENDING', 19200000),
    'active': (0xff00ffff, 'DENALI_TIMER_TC_ACTIVE', 19200000),
    'edge': (0xffff00ff, 'DENALI_TIMER_TC_EDGE', 19200000),
    'cntv': (0xffa000ff, 'DENALI_TIMER_TC_CNTV', 19200000),
}


def terminal(raw):
    return struct.unpack_from('<I', raw, 15*STRIDE+79*4)[0] in {c for c, *_ in STATES.values()}


def verify_frame(raw, state, *, clears=None, snapshot=None):
    verify_tiles(raw, STATES[state][0], clears=clears, bits_row=snapshot)
    require(snapshot is None or state == 'quiescent', 'snapshot requires a completion tile')


def verify_tiles(raw, color, *, clears=None, bits_row=None, timed_rows=None, route_masks=None,
                 dist_bits=None, typer_bits=None):
    require(len(raw) == STRIDE*64, 'wrong framebuffer size')
    require((route_masks is None) == (dist_bits is None) == (typer_bits is None), 'missing route readback')
    if route_masks is not None:
        require(timed_rows is None and bits_row is not None and re.fullmatch('[01]{8}', dist_bits) and
                re.fullmatch('[01]{16}', typer_bits) and len(route_masks) == 4 and
                all(re.fullmatch('[01]{16}', mask) for mask in route_masks), 'invalid route masks')
    if timed_rows is not None:
        require(bits_row is not None and len(timed_rows) == 2 and re.fullmatch('[01]{8}', timed_rows[0]) and
                re.fullmatch('[01]{16}', timed_rows[1]), 'invalid dwell rows')
    bits = ()
    if clears is not None:
        require(len(clears) == 2 and bits_row is None, 'wrong W1C witnesses')
        bits = clears
    elif bits_row is not None:
        require(re.fullmatch('[01]{8}', bits_row), 'invalid snapshot row')
        bits = tuple(bit == '1' for bit in bits_row)
    for y in range(64):
        expected = [WHITE if ((x ^ y) & 8) == 0 else 0 for x in range(64)]
        if y < 16:
            expected.extend([color]*16)
            for bit in bits:
                expected.extend([0]*4 + [WHITE if bit else 0xff0000ff]*16)
            if dist_bits is not None:
                for register in (dist_bits, typer_bits):
                    expected.extend([0]*20)
                    for bit in register:
                        expected.extend([0]*4 + [WHITE if bit == '1' else 0xff0000ff]*16)
        elif (route_masks is not None or timed_rows is not None) and (20 <= y < 36 or 40 <= y < 56):
            row = y//20 - 1
            groups = route_masks[2*row:2*row+2] if route_masks is not None else [timed_rows[row]]
            expected.extend([0]*16)
            for i, group in enumerate(groups):
                if i:
                    expected.extend([0]*20)
                for sample in group:
                    expected.extend([0]*4 + [WHITE if sample == '1' else 0xff0000ff]*16)
        width = len(expected)
        start = y*STRIDE
        require(struct.unpack_from(f'<{width}I', raw, start) == tuple(expected) and
                not any(raw[start+width*4:start+STRIDE]), f'probe row {y} differs or spills')


def verify_trace(trace, state):
    require(not LINE.findall(trace), 'probe must not assert or clear a PPI27 level')
    require(not any(k in trace for k in (b'ICC_IAR', b'ICC_EOIR', b'generating SGI')), 'unexpected delivery or SGI')
    cval = [int(n, 16) for n in re.findall(rb'gt_cval_write: timer 1 value 0x([0-9a-f]+)', trace)]
    ctl = [int(n, 16) for n in re.findall(rb'gt_ctl_write: timer 1 value 0x([0-9a-f]+)', trace)]
    # Only the fixture setup writes CNTV; the marker itself must write none.
    require(ctl == ([1] if state == 'cntv' else [2]), f'{state}: marker wrote CNTV_CTL: {ctl}')
    require(len(cval) == 1 and (cval[0] == 0x7fffffffffffffff if state == 'cntv' else cval[0] == 0x12345678),
            f'{state}: marker wrote CNTV_CVAL: {cval}')


def capture(qemu, dest, state):
    dest.mkdir()
    marker.assemble(dest, probe=True, tcg=True)
    define, *_ = STATES[state][1:2]
    defines = ('-DDENALI_TIMER_TC_ENTRY=1',) + ((f'-D{define}=1',) if define else ())
    link_fixture(dest, defines)
    frame = capture_frame(qemu, dest, terminal, cpu=f'cortex-a710,cntfrq={STATES[state][2]}', smp='1',
                          trace=('gicv3_redist_set_irq', 'gicv3_icc_iar0_read', 'gicv3_icc_iar1_read',
                                 'gicv3_icc_eoir_write', 'gicv3_icc_generate_sgi',
                                 'arm_gt_cval_write', 'arm_gt_ctl_write'))
    verify_frame(frame.read_bytes(), state)
    verify_trace((dest/'qemu.log').read_bytes(), state)
    return {'elf_sha256': sha(dest/'survey.elf'), 'frame_sha256': sha(frame), 'color': hex(STATES[state][0])}


def main():
    qemu, _ = firmware()
    require(os.geteuid() != 0 and sha(qemu) == QEMU_SHA, 'non-root and pinned QEMU required')
    os.umask(0o077)
    work = Path(tempfile.mkdtemp(prefix='timer-preflight-tcg-', dir=Path(__file__).resolve().parents[1]/'build'))
    print(work, flush=True)
    report = {state: capture(qemu, work/state, state) for state in STATES}
    for state in ('quiescent', 'enabled', 'cntv'):
        require(capture(qemu, work/f'{state}-repeat', state) == report[state], f'{state} not reproducible')
    (work/'verified.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
