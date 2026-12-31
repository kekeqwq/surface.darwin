from pathlib import Path
import struct
import sys
import tomllib
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import denali_timer_mask_tcg as tcg
import denali_timer_snapshot as field
from denali_handoff_marker import assemble
from denali_timer_preflight_tcg import STRIDE, verify_tiles


def read(offset, value=0):
    size = 8 if offset == 8 else 4
    return (f'gicv3_redist_read GICv3 redistributor 0x0 read: offset {offset:#x} data {value:#x} '
            f'size {size} secure 0\n').encode()


def write(offset, value):
    return read(offset, value).replace(b'read', b'write')


P = 1 << 27
HIGH = read(0x10200, P)
LOW = read(0x10200)
ENTRY = (b'arm_gt_cval_write gt_cval_write: timer 1 value 0x0\n' + tcg.RESTORE +
         read(8, 0x1000011) + read(0x14, 6) + write(0x14, 4) + read(0x14) +
         read(0x10c04) + read(0x10100) + HIGH + read(0x10300))
FINAL = read(0x10c04) + read(0x10100) + read(0x10300) + HIGH


def checkpoint(index, before, after, *, pstate=0x600003c5):
    x = [0]*31
    x[1:17] = [0x80b0000, 0, index, P, before, after, tcg.GAP_TICKS[index] or 1200,
               0x800000-index, 1, 0, 3, 0, 0, 1, 4, after]
    x[26] = 0x55
    cells = [f'PC={tcg.SAMPLE_PC:016x}', *(f'X{i:02}={n:016x}' for i, n in enumerate(x)), 'SP='+'0'*16]
    lines = [' '.join(cells[i:i+3]) for i in range(0, 33, 3)]
    return LOW + ('\n'.join(lines)+f'\nPSTATE={pstate:016x} -ZC- EL1h  BTYPE=0\n').encode()


class TimerMask(unittest.TestCase):
    def test_active_timer_requires_both_transitions_and_restore(self):
        trace = ENTRY + tcg.MASK + LOW + tcg.RESTORE + FINAL
        tcg.check_trace(trace, 'source')
        tcg.check_trace(ENTRY, 'baseline')
        for bad in (ENTRY, trace.replace(LOW, HIGH), trace.removesuffix(FINAL),
                    trace.replace(LOW, write(0x10280, P) + LOW), trace + write(0x10380, P),
                    trace.replace(LOW, LOW + b'arm_gt_cval_write gt_cval_write: timer 1 value 0x1\n'),
                    trace.replace(tcg.MASK, b''), trace.replace(tcg.RESTORE, b'')):
            with self.assertRaises(ValueError):
                tcg.check_trace(bad, 'source')
        with self.assertRaises(ValueError):
            tcg.check_trace(trace, 'baseline')

    def test_sticky_cannot_substitute_for_source(self):
        trace = write(0x10200, P) + ENTRY + tcg.MASK + HIGH*64 + tcg.RESTORE + FINAL
        tcg.check_trace(trace, 'sticky')
        with self.assertRaises(ValueError):
            tcg.check_trace(trace, 'source')
        with self.assertRaises(ValueError):
            tcg.check_trace(trace.replace(HIGH*64, HIGH*63), 'sticky')
        self.assertEqual(tcg.CASES['sticky'][1], tcg.CASES['source'][1])
        self.assertNotEqual(tcg.CASES['sticky'][2], tcg.CASES['source'][2])

    def test_no_fault_injection_in_field_or_combination_with_w1c(self):
        for options in ({}, {'wake': True}, {'wake': True, 'snapshot': True, 'clear': True},
                        {'wake': True, 'snapshot': True, 'fault': 'post'}):
            with self.assertRaises(ValueError):
                assemble(Path('.'), probe=True, mask=True, **options)

    def test_separate_manual_menu_and_explicit_confirmation(self):
        source = f'''[boot]
timeout = -1
default = "cpu-features"
[kits]
autoload = false
[[driver]]
path = "Payloads/SnapshotMarker.efi"
[[entry]]
id = "timer-snapshot"
title = "{field.TITLE}"
path = "Payloads/timer-snapshot.macho"
args = "window-auto=0"
confirm = "Original confirmation"
[[entry]]
id = "cpu-features"
type = "efi"
'''
        updated = tomllib.loads(field.menu(source, field.IMASK))
        self.assertEqual(updated['entry'][0]['confirm'], field.MASK_CONFIRM)
        self.assertEqual(updated['entry'][0]['id'], 'timer-imask')
        self.assertEqual(updated['boot'], tomllib.loads(source)['boot'])
        self.assertEqual(field.IMASK.switch.prior_count, 39)
        self.assertEqual(field.IMASK.files & field.SNAPSHOT.files, {field.usb.ACTIVE})
        prior = field.menu(source, field.IMASK)
        timed = tomllib.loads(field.menu(prior, field.DWELL))
        self.assertEqual(timed['boot'], updated['boot'])
        self.assertEqual(timed['entry'][0]['confirm'], field.DWELL_CONFIRM)
        self.assertEqual(timed['entry'][0]['id'], 'timer-dwell')
        self.assertEqual(timed['driver'], [{'path': 'Payloads/DwellMarker.efi'}])
        self.assertEqual(timed['entry'][1], updated['entry'][1])
        self.assertEqual(field.DWELL.switch.prior_count, 43)
        self.assertEqual(field.DWELL.files & field.IMASK.files, {field.usb.ACTIVE})
        with self.assertRaises(ValueError):
            field.menu(source.replace('timeout = -1', 'timeout = 0'), field.IMASK)
        for wrong in (source, prior.replace(field.MASK_CONFIRM, 'not the reviewed IMASK menu')):
            with self.assertRaises(ValueError):
                field.menu(wrong, field.DWELL)

    def test_missing_or_different_observation_rejected_before_capture(self):
        with patch.object(field.usb, 'load', return_value={'hardware_execution': True,
                          'marker_sha256': field.SNAPSHOT_MARKER_SHA, 'WETMSIPA': '00101010'}), \
                patch.object(tcg, 'verify_capture') as verify:
            with self.assertRaises(ValueError):
                field.verify_capture(Path('.'), field.IMASK)
            verify.assert_not_called()

    def test_dwell_rejects_incomplete_restoration_or_unprotected_variants(self):
        live = field.usb.load('evidence/denali-timer-imask-live.json')
        live['inferred_from_marker']['restored_CVAL_equals_entry'] = False
        with patch.object(field.usb, 'load', return_value=live), patch.object(tcg, 'verify_capture') as verify:
            with self.assertRaises(ValueError):
                field.verify_capture(Path('.'), field.DWELL)
            verify.assert_not_called()
        for flags in ({}, {'mask': True, 'clear': True}, {'mask': True, 'fault': 'partial'},
                      {'mask': True, 'fault': 'budget'}):
            with self.subTest(flags=flags), self.assertRaises(ValueError):
                assemble(Path('.'), probe=True, wake=True, snapshot=True, dwell=True, **flags)

    def test_timed_checks_bracket_each_read_and_require_restore(self):
        samples = []
        last = 0
        for i, gap in enumerate((0, 2400, 2400, 4800, 9600, 19200, 38400, 76800)):
            samples.append(checkpoint(i, last+gap, last+gap+2))
            last += gap+2
        trace = ENTRY + tcg.MASK + b''.join(samples) + tcg.RESTORE + FINAL
        ticks, io = tcg.check_trace(trace, 'source', dwell=True)
        self.assertEqual(ticks[-1][0]-ticks[0][1], 153612)
        self.assertEqual(io, ENTRY + tcg.MASK + LOW*8 + tcg.RESTORE + FINAL)
        for bad in (trace.replace(samples[1], checkpoint(1, 2401, 2404)),  # one tick short
                    trace.replace(samples[1], checkpoint(1, 2402, 2401)),
                    trace.replace(samples[1], checkpoint(1, 2402, 2404, pstate=0x305)),
                    trace.replace(samples[7], checkpoint(7, 614399, 614400)),
                    trace.replace(samples[0], LOW), trace.replace(samples[3], samples[4]),
                    trace.replace(LOW, write(0x10280, P)), trace + write(0x10380, P),
                    trace.removesuffix(tcg.RESTORE + FINAL)):
            with self.assertRaises(ValueError):
                tcg.check_trace(bad, 'source', dwell=True)
        for name, n in (('partial', 4), ('budget', 1)):
            partial = ENTRY + tcg.MASK + b''.join(samples[:n]) + tcg.RESTORE + FINAL
            self.assertIsNone(tcg.timed_rows(name))
            tcg.check_trace(partial, name, dwell=True)
            with self.assertRaises(ValueError):
                tcg.check_trace(partial, 'source', dwell=True)

    def test_group_replay_requires_exact_setup_and_no_later_group_writes(self):
        middle = b''.join(checkpoint(i, t, t+2) for i, t in
                          enumerate((0, 2410, 4820, 9630, 19240, 38450, 76860, 153670)))
        trace = ENTRY + tcg.MASK + middle + tcg.RESTORE + FINAL
        dist = (b'gicv3_dist_read GICv3 distributor read: offset 0x0 data 0x50 size 4 secure 0\n'
                b'gicv3_dist_read GICv3 distributor read: offset 0x4 data 0x37a0008 size 4 secure 0\n')
        for group, mask in enumerate((0, 0xffff0000)):
            setup = dist + write(0x10080, mask) + read(0x10080, mask)
            full = setup + trace
            ticks, io = tcg.check_trace(full, 'source', dwell=True, group=group)
            self.assertEqual(len(ticks), 8)
            self.assertEqual(io, setup+ENTRY+tcg.MASK+LOW*8+tcg.RESTORE+FINAL)
            for bad in (trace, setup+full, full.replace(b'0x50 ', b'0x52 '),
                        full.replace(read(0x10080, mask), b''), full + write(0x10080, mask)):
                with self.assertRaises(ValueError):
                    tcg.check_trace(bad, 'source', dwell=True, group=group)
            for wrong in (1-group, None):
                with self.assertRaises(ValueError):
                    tcg.check_trace(full, 'source', dwell=True, group=wrong)

    def test_dwell_frame_order_and_no_spill_or_partial_success(self):
        raw = bytearray(STRIDE*64)
        for y in range(64):
            for x in range(64):
                if not (x ^ y) & 8:
                    struct.pack_into('<I', raw, y*STRIDE+x*4, 0xffffffff)
        rows = ('11100000', '0000000000010000')
        for i, bits in enumerate((tcg.OBSERVED, *rows)):
            for y in range(i*20, i*20+16):
                if i == 0:
                    struct.pack_into('<16I', raw, y*STRIDE+64*4, *([tcg.GREEN]*16))
                for x, b in enumerate(bits):
                    color = 0xffffffff if b == '1' else tcg.BLUE
                    struct.pack_into('<16I', raw, y*STRIDE+(84+20*x)*4, *([color]*16))
        verify_tiles(raw, tcg.GREEN, bits_row=tcg.OBSERVED, timed_rows=rows)
        for wrong in ((rows[0][::-1], rows[1]), (rows[0], rows[1][::-1]), None):
            with self.assertRaises(ValueError):
                verify_tiles(raw, tcg.GREEN, bits_row=tcg.OBSERVED, timed_rows=wrong)
        raw[55*STRIDE+400*4] = 1
        with self.assertRaises(ValueError):
            verify_tiles(raw, tcg.GREEN, bits_row=tcg.OBSERVED, timed_rows=rows)
