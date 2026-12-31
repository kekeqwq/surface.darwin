import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
from install_nvme_composite_xnu import mount_observation


class CompositeMountObservation(unittest.TestCase):
    def report(self, *rows):
        pc = 0x1234
        trace = ''.join(f' PC={pc:016x} X00={a:016x} X01={b:016x}\nX02={c:016x}\n' for a, b, c in rows)
        return mount_observation(trace, pc)

    def test_missing_vfs_registration(self):
        report = self.report((42, 19, 0), (5, 19, 0))
        self.assertEqual(report['result'], 'ENODEV')
        self.assertFalse(report['filesystem_callback'])
        self.assertFalse(report['mounted_readonly'])

    def test_callback_error_is_distinct(self):
        report = self.report((40, 1, 0), (41, 66, 0), (5, 66, 0))
        self.assertEqual(report['errno'], 66)
        self.assertTrue(report['filesystem_callback'])
        self.assertFalse(report['mounted_readonly'])

    def test_success_requires_readonly_mount_confirmation(self):
        rows = ((40, 1, 0), (41, 0, 0), (5, 0, 0))
        self.assertTrue(self.report(*rows, (6, 1, 1))['mounted_readonly'])
        for bad in (rows, (*rows, (6, 1, 0)), ((5, 19, 0),),
                    ((40, 1, 0), (41, 19, 0), (5, 66, 0))):
            with self.assertRaises(ValueError):
                self.report(*bad)
