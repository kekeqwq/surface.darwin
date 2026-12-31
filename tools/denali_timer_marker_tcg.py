"""Rehearse the terminal OLED timer-line marker in diskless QEMU virt."""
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
from sources import ROOT

COLORS = {'normal': 0xff00ff00, 'context': 0xff909090, 'busy': 0xff0000ff, 'disarmed': 0xffffff00,
          'cleanup': 0xffff0000, 'post': 0xff00ffff, 'pre': 0xffff00ff}
EVENTS = ('gicv3_redist_set_irq', 'gicv3_icc_iar0_read', 'gicv3_icc_iar1_read', 'gicv3_icc_eoir_write',
          'gicv3_icc_generate_sgi', 'arm_gt_cval_write', 'arm_gt_ctl_write')


def terminal(raw):
    return struct.unpack_from('<I', raw, 64*4)[0] in COLORS.values()


def verify_frame(raw, state):
    require(len(raw) == STRIDE*64, 'wrong framebuffer size')
    for y in range(64):
        width = 80 if y < 16 else 64
        expected = [WHITE if ((x ^ y) & 8) == 0 else 0 for x in range(64)]
        if y < 16:
            expected.extend([COLORS[state]]*16)
        start = y*STRIDE
        require(struct.unpack_from(f'<{width}I', raw, start) == tuple(expected) and
                not any(raw[start+width*4:start+STRIDE]), f'timer marker row {y} differs or spills')


def verify_trace(trace, state):
    fired = state in ('normal', 'post', 'cleanup')
    levels = [(int(cpu, 16), int(level)) for cpu, level in LINE.findall(trace)]
    require(levels == ([(0, 1), (0, 0)] if fired else []), 'wrong PPI27 level sequence')
    require(not any(k in trace for k in (b'ICC_IAR', b'ICC_EOIR', b'generating SGI')), 'unexpected delivery or SGI')
    cval = [int(n, 16) for n in re.findall(rb'gt_cval_write: timer 1 value 0x([0-9a-f]+)', trace)]
    ctl = [int(n, 16) for n in re.findall(rb'gt_ctl_write: timer 1 value 0x([0-9a-f]+)', trace)]
    require(cval and ctl and (cval[0], ctl[0]) == (0x12345678, 2), 'missing initial CNTV sentinel')
    if state in ('context', 'busy', 'pre'):
        require(cval == [0x12345678] and ctl == [2], 'CNTV programmed after preflight refusal or fault')
    elif state == 'cleanup':
        require(len(cval) == 2 and cval[1] != cval[0] and ctl == [2, 1, 0], 'cleanup control did not leave an unconfirmed restore')
    else:
        require(len(cval) == 3 and cval[1] != cval[0] and cval[-1] == cval[0] and
                ctl == ([2, 0, 2] if state == 'disarmed' else [2, 1, 0, 2]), 'CNTV sentinel not restored')
    return levels


def capture(qemu, dest, state):
    dest.mkdir()
    fault = None if state in ('normal', 'context', 'busy') else state
    marker.assemble(dest, timer=True, tcg=True, fault=fault)
    link_fixture(dest, ('-DDENALI_TIMER_TC_ENTRY=1', *(['-DDENALI_TIMER_TC_BUSY=1'] if state == 'busy' else [])))
    frequency = 20000000 if state == 'context' else 19200000
    frame = capture_frame(qemu, dest, terminal, cpu=f'cortex-a710,cntfrq={frequency}', smp='1', trace=EVENTS)
    verify_frame(frame.read_bytes(), state)
    levels = verify_trace((dest/'qemu.log').read_bytes(), state)
    return {'elf_sha256': sha(dest/'survey.elf'), 'frame_sha256': sha(frame),
            'color': hex(COLORS[state]), 'ppi27_levels': levels}


def main():
    qemu, _ = firmware()
    require(os.geteuid() != 0 and sha(qemu) == QEMU_SHA, 'non-root and pinned QEMU required')
    os.umask(0o077)
    work = Path(tempfile.mkdtemp(prefix='timer-marker-tcg-', dir=ROOT/'build'))
    print(work, flush=True)
    report = {state: capture(qemu, work/state, state) for state in COLORS}
    for state in ('normal', 'pre', 'post', 'cleanup'):
        require(capture(qemu, work/f'{state}-repeat', state) == report[state], f'{state} not reproducible')
    (work/'verified.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
