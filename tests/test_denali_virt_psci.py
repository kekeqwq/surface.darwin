from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
from denali_virt_psci import EXPECTED, IRQ_EXPECTED, NEGATIVE, REPLY, REQUEST, SELF_IPI, TIMER, check_output


class VirtPsciOutput(unittest.TestCase):
    def test_ack_does_not_stand_in_for_secondary_execution(self):
        check_output(EXPECTED)
        lines = EXPECTED.splitlines(keepends=True)
        for control in (b''.join(lines[:2]), b''.join(lines[1:]),
                        EXPECTED.replace(b'MPIDR=1', b'MPIDR=0'),
                        EXPECTED.replace(b'CONTEXT=5678', b'CONTEXT=1234'),
                        EXPECTED+lines[2], b''.join(lines[::-1])):
            with self.assertRaises(ValueError):
                check_output(control)

    def test_timer_and_one_way_sgi_do_not_substitute_for_round_trip(self):
        check_output(EXPECTED+IRQ_EXPECTED, irq=True)
        for missing in (b'', TIMER, TIMER+SELF_IPI, IRQ_EXPECTED.replace(SELF_IPI, b''),
                        TIMER+SELF_IPI+REQUEST, TIMER+SELF_IPI+REPLY,
                        TIMER+SELF_IPI+REPLY+REQUEST, IRQ_EXPECTED+REPLY,
                        IRQ_EXPECTED[len(TIMER):], *NEGATIVE.values()):
            with self.assertRaises(ValueError):
                check_output(EXPECTED+missing, irq=True)
