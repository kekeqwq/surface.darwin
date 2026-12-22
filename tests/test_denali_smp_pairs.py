import copy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
from denali_smp_pairs import validate, OMIT
from test_denali_single import apple


class SmpPairs(unittest.TestCase):
    def test_only_the_selected_cpu_and_psci_may_differ(self):
        full, base = apple()
        for k in OMIT:
            base['/chosen'].pop(k, None)
        base['/chosen/memory-map']['TrustCache'] = bytes(16)
        for cpu, affinity in ((1, 0x100), (4, 0x10000)):
            key = f'/cpus/cpu{cpu}'
            chosen = base | {key: full[key], '/psci': full['/psci']}
            self.assertEqual(validate(base, full, chosen, cpu)['secondary_affinity'], affinity)
            for node, prop, replacement in ((key, 'reg', bytes(4)), ('/psci', 'method', b'hvc\0'),
                                             ('/chosen', 'darwinboot-memory-outside', bytes(16)),
                                             ('/chosen/memory-map', 'TrustCache', b'x'*16)):
                bad = copy.deepcopy(chosen)
                bad[node][prop] = replacement
                with self.assertRaises(ValueError):
                    validate(base, full, bad, cpu)
            with self.assertRaises(ValueError):
                validate(base, full, chosen|{'/cpus/cpu2': full['/cpus/cpu2']}, cpu)
        with self.assertRaises(ValueError):
            validate(base, full, base, 3)
