import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import denali_vm_layout as geom
import denali_vm_tcg as tcg


class DenaliVm(unittest.TestCase):
    def test_head_geometry(self):
        p = geom.plan()
        self.assertEqual(p['reserve_bytes'], 96 << 20)
        self.assertEqual(p['first_page_fragment_bytes'], (2 << 20)-16384)
        self.assertEqual(p['complete_2mib_blocks'], 115)
        self.assertEqual(p['last_page_fragment_bytes'], 0x7c000)
        self.assertEqual(p['partial_boundary_pages'], 508+124)
        for args in ((geom.BASE, geom.VA+4096, geom.HEAD), (geom.BASE, geom.VA, geom.HEAD+1),
                     ((1<<64)-4096, (1<<64)-4096, 8192)):
            with self.assertRaises(ValueError):
                geom.cover(*args)

    def test_trace_profile_isolation(self):
        common = [tcg.span.ENTRY, tcg.ARM, tcg.VM, tcg.TTBR]
        tcg.validate(common+[tcg.DONE])
        tcg.validate(common+[tcg.HEAD_DONE], head=True)
        with self.assertRaises(ValueError):
            tcg.validate(common+[tcg.DONE], head=True)
        with self.assertRaises(ValueError):
            tcg.validate(common[:-1]+[tcg.HEAD_DONE], head=True)
