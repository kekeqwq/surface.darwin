from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
from denali_smp_c2_tcg import DUAL_PATH, START
from denali_smp_xcall_tcg import COOKIE, check_roundtrip


class SmpXcall(unittest.TestCase):
    def test_requires_matching_cookie_and_interrupt_direction(self):
        head = [(1, 0, COOKIE), (2, 1, COOKIE)]
        reply = (3, 0, COOKIE)
        success = (4, 0, COOKIE)
        timeout = (6, 0, 0)
        # The two driver matchers can enter ArmCpu::start before the primary registers.
        interleaved = (START, START, *DUAL_PATH[1:3], *DUAL_PATH[4:])
        def trial(rows, events=interleaved):
            return {'fileset_sha256': 'same-build', 'events': events, 'xcall': rows}

        good, negative = trial(head+[reply, success]), trial(head+[timeout])
        check_roundtrip(good, negative)
        for rows in (head+[success], head+[success, reply], head+[(3, 1, COOKIE), success],
                     head+[(3, 0, COOKIE+1), success], head+[reply, reply, success]):
            with self.assertRaises(ValueError):
                check_roundtrip(trial(rows), negative)
        with self.assertRaises(ValueError):
            check_roundtrip(good, trial(head+[reply, timeout]))
        with self.assertRaises(ValueError):
            check_roundtrip(trial(head+[reply, success], events=interleaved[:-1]), negative)
