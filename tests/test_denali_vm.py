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

    def test_model_has_no_prefix_or_suffix(self):
        cases = ((0x48004000, 0xa878000, 83), (geom.BASE, geom.HEAD, 115))
        for pa, length, blocks in cases:
            pool = pa+0xdd7000
            tt = geom.bootstrap_model(pa, geom.VA, length, pool)
            for root, base in enumerate((pa, geom.VA)):
                self.assertEqual(sum(bool(x) for x in tt[root]), 1)
                first = (base >> 21) & 511
                self.assertEqual(tt[root+2][first] & 0xfffffffff000, pool+4*4096)
                self.assertEqual(tt[root+2][first+1] & 0xfffffffff000, (pa+0x200000) & -0x200000)
                self.assertEqual(tt[root+2][first+blocks+1] & 0xfffffffff000, pool+5*4096)
                self.assertEqual(sum(bool(x) for x in tt[root+2]), blocks+2)
            self.assertEqual(tt[4][:4], [0]*4)
            self.assertEqual(tt[4][4] & 0xfffffffff000, pa)
            self.assertEqual(tt[5][123] & 0xfffffffff000, pa+length-4096)
            self.assertEqual(tt[5][124:], [0]*(512-124))

    def test_trace_profile_isolation(self):
        common = [tcg.span.ENTRY, tcg.ARM, tcg.VM, tcg.TTBR]
        tcg.validate(common+[tcg.DONE])
        tcg.validate(common+[tcg.HEAD_DONE], head=True)
        with self.assertRaises(ValueError):
            tcg.validate(common+[tcg.DONE], head=True)
        with self.assertRaises(ValueError):
            tcg.validate(common[:-1]+[tcg.HEAD_DONE], head=True)
        tcg.validate(tcg.NARROW_PCS, narrow=True)
        with self.assertRaises(ValueError):
            tcg.validate(tcg.NARROW_PCS[:2]+tcg.NARROW_PCS[3:], narrow=True)
