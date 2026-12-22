from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
from denali_armcpu_capacity import publish_after_registration


class ArmCpuRegistration(unittest.TestCase):
    def test_publish_follows_the_only_secondary_registration_guard(self):
        source = ('bool ArmCpu::finishSecondary (void)\n{\n'
                  '  kern_return_t status = ml_processor_register (&info, &machProcessor, &ipi_handler, &pmi);\n'
                  '  if (status != KERN_SUCCESS) { armcpu_smp_fail[logicalId] = 4; return false; }\n'
                  '  setCPUNumber (info.log_id);\n  return true;\n}\n')
        marked = publish_after_registration(source)
        publish = '  __atomic_store_n(&denali_smp_affinity[logicalId], info.phys_id, __ATOMIC_RELEASE);\n'
        self.assertEqual(marked.count(publish), 1)
        self.assertEqual(marked.replace(publish, ''), source)
        self.assertLess(marked.index('return false; }'), marked.index(publish))
        self.assertLess(marked.index(publish), marked.index('setCPUNumber'))
        for bad in (source+source, source.replace('!= KERN_SUCCESS', '== KERN_SUCCESS')):
            with self.assertRaises(ValueError):
                publish_after_registration(bad)
