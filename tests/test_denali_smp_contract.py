from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import denali_smp_contract as s


def events(rows):
    return tuple(s.Event(i+1, *row) for i, row in enumerate(rows))


class SmpObservations(unittest.TestCase):
    def test_partial_and_interleaved_events(self):
        for pair, value in (('same-cluster', 0x10001), ('cross-cluster', 0x100000001)):
            rows = s.expected(pair)
            self.assertEqual(s.sgi_value(pair), value)
            self.assertEqual(s.verify(pair, events(rows[:2])), s.Result(True, False, False, False, 2))
            self.assertEqual(s.verify(pair, events(rows[:3])), s.Result(True, True, False, False, 3))
            interleaved = [rows[i] for i in (0, 2, 3, 6, 7, 8, 9, 1, 4, 5)]
            self.assertEqual(s.verify(pair, events(interleaved)), s.Result(True, True, True, True, 10))
            self.assertEqual(s.verify(pair, events(interleaved[:7])), s.Result(False, True, False, True, 7))

    def test_wrong_affinity_prerequisite_or_interrupt_is_rejected(self):
        rows = list(s.expected('cross-cluster'))
        for index, bad in [(1, ('cpu_on_return', 0, -3)), (2, ('secondary_entry', 0x100, 0x100)),
                           (5, ('timer_handler_entered', 0, 27)), (7, ('ipi_handler_entered', 0x10000, 1)),
                           (8, ('ipi_to_boot', 0, 0x10000))]:
            with self.assertRaises(ValueError):
                s.verify('cross-cluster', events(rows[:index]+[bad]))
        for bad in (rows[:4]+rows[5:], rows[:7]+[rows[6]], rows[:7]+rows[8:]):
            with self.assertRaises(ValueError):
                s.verify('cross-cluster', events(bad))
