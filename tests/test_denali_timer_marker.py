from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
from denali_timer_field_bundle import TITLE, menu
from denali_timer_marker_tcg import COLORS, STRIDE, WHITE, verify_frame, verify_trace


class TimerMarker(unittest.TestCase):
    def test_cleanup_fault_tile_not_success(self):
        raw = bytearray(64*STRIDE)
        for y in range(64):
            for x in range(64):
                struct.pack_into('<I', raw, STRIDE*y+4*x, WHITE if ((x ^ y) & 8) == 0 else 0)
            if y < 16:
                for x in range(64, 80):
                    struct.pack_into('<I', raw, STRIDE*y+4*x, COLORS['cleanup'])
        verify_frame(raw, 'cleanup')
        with self.assertRaises(ValueError):
            verify_frame(raw, 'normal')
        raw[4*80] = 1
        with self.assertRaises(ValueError):
            verify_frame(raw, 'cleanup')

    def test_timer_trace_requires_comparator_restore_not_just_deassertion(self):
        edge = b'GICv3 redistributor 0x0 interrupt 27 level changed to 1\n'
        trace = (edge + edge.replace(b'to 1', b'to 0') +
                 b'gt_cval_write: timer 1 value 0x12345678\ngt_cval_write: timer 1 value 0x55\n'
                 b'gt_ctl_write: timer 1 value 0x2\ngt_ctl_write: timer 1 value 0x1\n'
                 b'gt_ctl_write: timer 1 value 0x0\n')
        verify_trace(trace, 'cleanup')
        with self.assertRaises(ValueError):
            verify_trace(trace, 'post')
        verify_trace(trace+b'gt_cval_write: timer 1 value 0x12345678\ngt_ctl_write: timer 1 value 0x2\n', 'post')

    def test_only_manual_timer_entry_replaces_prior_gic_entry(self):
        prior = '''[boot]
timeout = -1
default = "cpu-features"
[kits]
autoload = false
[[driver]]
path = "Payloads/GicMarker.efi"
[[entry]]
id = "gic-marker"
title = "Denali GIC survey - read-only terminal test"
path = "Payloads/gic-marker.macho"
args = "window-auto=0"
confirm = "Synthetic diagnostic, manual power off required. Continue?"
[[entry]]
id = "cpu-features"
type = "efi"
'''
        self.assertIn(TITLE, menu(prior))
        self.assertIn('default = "cpu-features"', menu(prior))
        with self.assertRaises(ValueError):
            menu(prior.replace('timeout = -1', 'timeout = 1'))
