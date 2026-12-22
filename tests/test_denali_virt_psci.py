from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
from denali_virt_psci import EXPECTED, check_output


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
