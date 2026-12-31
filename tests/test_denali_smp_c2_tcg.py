from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
from denali_smp_c2_tcg import DUAL_PATH, SINGLE_PATH, START, observe, observe_irq, verify_irq, verify_pair


class SmpC2Observation(unittest.TestCase):
    def test_requires_distinct_ordered_secondary_execution(self):
        def result(events):
            return {'fileset_sha256': 'verified fixture', 'events': events}

        single = result(SINGLE_PATH)
        verify_pair({'single': single, 'dual': result(DUAL_PATH)})
        for bad in (DUAL_PATH[:-1], DUAL_PATH[:-2]+DUAL_PATH[-2:][::-1],
                    DUAL_PATH+('_arm_init_cpu',), SINGLE_PATH):
            with self.assertRaises(ValueError):
                verify_pair({'single': single, 'dual': result(bad)})
        with self.assertRaises(ValueError):
            verify_pair({'single': result(DUAL_PATH), 'dual': result(DUAL_PATH)})

    def test_psci_witness_is_scoped_and_checked(self):
        call = ('arm_psci_call PSCI Call x0=0x00000000c4000003 x1=0x0000000000000001 '
                'x2=0x0000000040001000 x3=0x0000000000000000 cpuid=0x0\n')
        start = ' PC=0000000000000100 X00=0000000000000000\n'
        symbols = {START: 0x100}
        self.assertEqual(observe(call+start+call, symbols, 0x40000000, 0x2000), [START, 'CPU_ON(1)'])
        for bad in (call.replace('cpuid=0x0', 'cpuid=0x1'), call.replace('40001000', '40002000'),
                    call.replace('0000000000000001', '0000000000000100'), call.replace('c4000003', '84000003')):
            with self.assertRaises(ValueError):
                observe(start+bad, symbols, 0x40000000, 0x2000)

    def test_irq_needs_ack_eoi_and_unambiguous_sender(self):
        symbols = {'_processor_dostartup': 1, '_arm_init_cpu': 2, '_processor_up': 3}
        head = (' PC=0000000000000001 X00=0000000000000400\n'
                ' PC=0000000000000002 X00=0000000000008000\n'
                ' PC=0000000000000003 X00=0000000000000400\n')

        def send(sender, target_mask):
            return (f'gicv3_icc_generate_sgi GICv3 CPU i/f 0x{sender} generating SGI 0 IRM 0 '
                    f'target affinity 0x0xx targetlist 0x{target_mask}\n')

        def ack(dest, intid):
            return f'gicv3_icc_iar1_read GICv3 ICC_IAR1 read cpu 0x{dest} value 0x{intid:x}\n'

        def eoi(dest, intid):
            return f'gicv3_icc_eoir_write GICv3 ICC_EOIR1 write cpu 0x{dest} value 0x{intid:x}\n'

        routes = send(1, 2)+ack(1, 0)+eoi(1, 0)+send(0, 2)+ack(1, 0)+eoi(1, 0)+send(1, 1)+ack(0, 0)+eoi(0, 0)
        good = head+routes+ack(1, 27)+eoi(1, 27)

        def verify(trace):
            verify_irq({'single': {'irq': {'secondary_processor_up': False, 'receipts': {}}},
                        'dual': {'irq': observe_irq(trace, symbols, True)}})

        verify(good)
        for bad in (good.removesuffix(eoi(1, 27)), good.replace(ack(1, 27), ack(0, 27)),
                    good.replace(send(0, 2), send(0, 2)+send(1, 2)),
                    good.replace(send(1, 1), ''), good.replace(head, head.replace('0400\n', '0401\n', 1))):
            with self.assertRaises(ValueError):
                verify(bad)
