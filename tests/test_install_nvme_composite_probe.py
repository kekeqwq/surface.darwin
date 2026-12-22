from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
from install_nvme_composite_probe import derive, prepare
import install_gpt_plan as plan


class CompositeProbe(unittest.TestCase):
    def test_only_fixed_read_is_added_to_stock_transport(self):
        root = Path(__file__).resolve().parents[1]
        source = (root/'probe/nvme_ro.c').read_text()
        variant = derive(source)
        self.assertEqual(variant.count('COMPOSITE_APFS_LBA'), 1)
        self.assertIn('issue(s, b, 1, 2, 1, DATA, (uint32_t)COMPOSITE_APFS_LBA, 0, 7)', variant)
        self.assertLess(variant.index('!equal(s->table, denali_composite_entries'), variant.index('COMPOSITE_APFS_LBA'))
        for bad in (source+source, source.replace('high + 1 : 2', 'high + 2 : 2')):
            with self.assertRaises(ValueError):
                derive(bad)
        with tempfile.TemporaryDirectory() as work:
            p = Path(work)
            prepare(p, plan.plan(plan.DENALI_SECTORS), bytes(4096))
            self.assertEqual((p/'nvme_ro.c').read_text(), variant)
            self.assertEqual((root/'probe/nvme_ro.c').read_text(), source)
