from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
from denali_armcpu12_link import verify_map, ARRAYS


class ArmCpuLink(unittest.TestCase):
    def test_requires_new_archive_and_exact_array_sizes(self):
        arc = Path('/fixture/new/libArmCpu.a')
        header = f'[1] {arc}(ArmCpu.o)\n'
        rows = [f'0x1234 0x{240 if name == "armcpu_smp_sys" else 48:x} [1] _{name}' for name in ARRAYS]
        linked = '\n'.join(rows)
        self.assertEqual(verify_map(header+linked, arc)['armcpu_smp_sys'], 240)
        observed = header+linked+'\n0x1280 0x30 [1] _denali_smp_observed'
        self.assertEqual(verify_map(observed, arc, observer=True)['denali_smp_observed'], 48)
        with self.assertRaises(ValueError):
            verify_map(observed, arc)
        with self.assertRaises(ValueError):
            verify_map(header+linked, arc, observer=True)
        sampled = observed+'\n0x1300 0x30 [1] _denali_smp_affinity\n0x1400 0x60 [1] _denali_smp_read_code'
        self.assertEqual(verify_map(sampled, arc, observer=True, sampler=True)['denali_smp_affinity'], 48)
        with self.assertRaises(ValueError):
            verify_map(sampled.replace('[1] _denali_smp_read_code', '[2] _denali_smp_read_code'),
                       arc, observer=True, sampler=True)
        for bad in (header+linked.replace('[1] _', '[2] _', 1),
                    header+linked.replace('0x30', '0x20', 1),
                    header+'[2] /fixture/old/libArmCpu.a(ArmCpu.o)\n'+linked,
                    header+linked+'\n'+rows[0], header+'\n'.join(rows[:-1])):
            with self.assertRaises(ValueError):
                verify_map(bad, arc)
