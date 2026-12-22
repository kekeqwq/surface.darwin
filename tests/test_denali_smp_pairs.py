import copy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
from denali_smp_pairs import boot_args, validate, OMIT
from test_denali_single import apple


class SmpPairs(unittest.TestCase):
    def test_pair_args_require_self_ipi_and_do_not_mutate_config(self):
        base = {'entry': [{'type': 'xnu', 'args': 'window-auto=0'}]}
        result = boot_args(base)
        self.assertEqual(result['required_pair_args'].split(),
                         ['window-auto=0', 'armcpu-self-ipi=1', 'armcpu-spi-ipi=0', 'smp-gic=0'])
        self.assertEqual(base['entry'][0]['args'], 'window-auto=0')
        self.assertFalse(result['emit_field_config'])
        for suffix in ('cpus=1', 'cpumask=3', 'armcpu-self-ipi=0', 'armcpu-spi-ipi=1', 'smp-gic=1'):
            with self.assertRaises(ValueError):
                boot_args({'entry': [{'type': 'xnu', 'args': f'window-auto=0 {suffix}'}]})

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
