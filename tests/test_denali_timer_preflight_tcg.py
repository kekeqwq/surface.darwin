from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
from denali_timer_preflight_tcg import STATES, verify_frame, verify_trace


class TimerPreflight(unittest.TestCase):
    def test_quiescent_frame_is_green_and_cntv_only_fixture_writes(self):
        raw = bytearray(64*11520)
        for y in range(64):
            for x in range(64):
                struct.pack_into('<I', raw, 11520*y+4*x, 0xffffffff if ((x ^ y) & 8) == 0 else 0)
            if y < 16:
                for x in range(64, 80):
                    struct.pack_into('<I', raw, 11520*y+4*x, STATES['quiescent'][0])
        verify_frame(bytes(raw), 'quiescent')
        with self.assertRaises(ValueError):
            verify_frame(bytes(raw), 'enabled')
        verify_trace(b'gt_cval_write: timer 1 value 0x12345678\ngt_ctl_write: timer 1 value 0x2\n', 'quiescent')
        with self.assertRaises(ValueError):
            verify_trace(b'gt_cval_write: timer 1 value 0x12345678\ngt_ctl_write: timer 1 value 0x2\n'
                         b'gt_ctl_write: timer 1 value 0x1\n', 'quiescent')

    def test_cntv_state_requires_far_future_fixture_write(self):
        verify_trace(b'gt_cval_write: timer 1 value 0x7fffffffffffffff\ngt_ctl_write: timer 1 value 0x1\n', 'cntv')
        with self.assertRaises(ValueError):
            verify_trace(b'gt_cval_write: timer 1 value 0x12345678\ngt_ctl_write: timer 1 value 0x1\n', 'cntv')
