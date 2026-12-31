from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
from denali_timer_line_tcg import CASES, observe


class TimerLineObservation(unittest.TestCase):
    def test_normal_requires_cpu0_assert_and_deassert_without_delivery(self):
        hi = b'gicv3_redist_set_irq GICv3 redistributor 0x0 interrupt 27 level changed to 1\n'
        lo = hi.replace(b'to 1', b'to 0')
        uart = CASES['normal'][1]
        self.assertEqual(observe('normal', uart, hi+lo), [(0, 1), (0, 0)])
        for trace in (hi, lo+hi, hi+lo.replace(b'0x0', b'0x1'), hi+lo+hi,
                      hi+lo+b'GICv3 ICC_IAR1 read cpu 0x0 value 0x1b\n'):
            with self.assertRaises(ValueError):
                observe('normal', uart, trace)

    def test_refusal_and_timeout_require_no_timer_line(self):
        hi = b'GICv3 redistributor 0x0 interrupt 27 level changed to 1\n'
        for case in ('disarmed', 'ppi-enabled', 'timer-enabled', 'fault-before-arm'):
            self.assertEqual(observe(case, CASES[case][1], b''), [])
            with self.assertRaises(ValueError):
                observe(case, CASES[case][1], hi)
            with self.assertRaises(ValueError):
                observe(case, CASES['normal'][1], b'')

    def test_line_deassertion_does_not_override_a_cleanup_fault(self):
        hi = b'gicv3_redist_set_irq GICv3 redistributor 0x0 interrupt 27 level changed to 1\n'
        trace = hi + hi.replace(b'to 1', b'to 0')
        for case, other in (('fault-after-pending', 'fault-during-cleanup'),
                            ('fault-during-cleanup', 'fault-after-pending')):
            self.assertEqual(observe(case, CASES[case][1], trace), [(0, 1), (0, 0)])
            with self.assertRaises(ValueError):
                observe(case, CASES[other][1], trace)
            with self.assertRaises(ValueError):
                observe(case, CASES['normal'][1], trace)
