from itertools import permutations
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
from denali_armcpu_capacity import order_secondary_start, publish_after_registration


class ArmCpuRegistration(unittest.TestCase):
    def test_pending_rendezvous_has_a_drainer_in_every_sequentially_consistent_order(self):
        # Model one unique secondary: its enqueue then ready-load; the boot
        # core's ready-store then exchange. A positive ready-load lets the
        # secondary's thread add its own exchange, which also takes once.
        for order in permutations(('enqueue', 'check', 'ready', 'boot_scan', 'peer_scan')):
            if not (order.index('enqueue') < order.index('check') < order.index('peer_scan') and
                    order.index('ready') < order.index('boot_scan')):
                continue
            ready = pending = scan_peer = False
            dispatched = 0
            for event in order:
                if event == 'enqueue':
                    pending = True
                elif event == 'check':
                    scan_peer = ready
                elif event == 'ready':
                    ready = True
                elif event == 'boot_scan' or scan_peer:
                    dispatched += pending
                    pending = False
            self.assertFalse(pending, order)
            self.assertEqual(dispatched, 1, order)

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

    def test_registration_can_start_secondary_before_return(self):
        fixture = r'''
bool ArmCpu::finishSecondary (void)
{
  Info info = { 5, 0x10000 };
  kern_return_t status = ml_processor_register (&info, &machProcessor, &ipi_handler, &pmi);
  if (status != KERN_SUCCESS) { armcpu_smp_fail[logicalId] = 4; return false; }
  setCPUNumber (info.log_id);
  armcpu_smp_step[logicalId] = 2;
  setCPUState (kIOCPUStateUninitalized);
  return true;
}
'''
        fixed = order_secondary_start(publish_after_registration(fixture))
        root = Path(__file__).resolve().parents[1]
        prefix = r'''
#include <cassert>
#include "denali_smp_bits.h"
using kern_return_t = int;
enum { KERN_SUCCESS=0, kIOCPUStateUninitalized=1, kIOCPUStateRunning=2 };
struct Info { unsigned log_id, phys_id; };
unsigned denali_smp_affinity[12], armcpu_smp_step[12], armcpu_smp_fail[12];
struct ArmCpu {
  unsigned logicalId=5, number=0, state=0;
  int machProcessor=0, ipi_handler=0, pmi=0;
  bool reject=false;
  void setCPUNumber(unsigned n) { number=n; }
  void setCPUState(unsigned s) { state=s; }
  bool finishSecondary (void);
  kern_return_t ml_processor_register (Info *info, int *, int *, int *) {
    assert(number==info->log_id && state==kIOCPUStateUninitalized);
    assert(denali_smp_affinity[logicalId]==0);
    if (reject) return -1;
    setCPUState(kIOCPUStateRunning);
    denali_smp_advance(&armcpu_smp_step[logicalId], 7);
    return KERN_SUCCESS;
  }
};
'''
        main = r'''
int main() {
  ArmCpu bad; bad.reject=true;
  assert(!bad.finishSecondary());
  assert(denali_smp_affinity[5]==0 && armcpu_smp_fail[5]==4 && armcpu_smp_step[5]==0);
  ArmCpu good;
  assert(good.finishSecondary());
  assert(good.state==kIOCPUStateRunning && armcpu_smp_step[5]==7 && denali_smp_affinity[5]==0x10000);
}
'''
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp)/'cpu-order'
            subprocess.run([os.environ.get('CXX', 'c++'), '-std=c++17', '-Wall', '-Wextra', '-Werror',
                            '-I', str(root/'probe'), '-x', 'c++', '-', '-o', str(exe)],
                           input=prefix+fixed+main, text=True, check=True, timeout=20)
            subprocess.run([str(exe)], check=True, timeout=10)
