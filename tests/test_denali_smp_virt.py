from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
from denali_smp_virt import classify


class VirtTopology(unittest.TestCase):
    def test_separate_cpu_map_from_mpidr_and_conduit(self):
        self.assertFalse(classify((0, 1), ('cluster0',), 'hvc', 'same-cluster')['denali_affinity_match'])
        for case, method, smc in (('cross-cluster', 'hvc', False), ('cross-cluster-smc', 'smc', True)):
            report = classify((0, 1), ('cluster0', 'cluster1'), method, case)
            self.assertFalse(report['denali_affinity_match'])
            self.assertIs(report['denali_psci_match'], smc)
        for affinities, clusters, method in (((0, 0x10000), ('cluster0', 'cluster1'), 'hvc'),
                                             ((0, 1), ('cluster0',), 'hvc'),
                                             ((0, 1), ('cluster0', 'cluster1'), 'smc')):
            with self.assertRaises(ValueError):
                classify(affinities, clusters, method, 'cross-cluster')
