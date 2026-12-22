from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
from install_nvme_composite_xnu import check_commands, validate_map


class CompositeXnu(unittest.TestCase):
    def test_foreign_trace_has_only_identify_command(self):
        enter, leave = 0x100, 0x200
        raw = ('pci_nvme_admin_cmd pre-EBS discovery\n PC=0000000000000100 X00=0\n'
               'pci_nvme_admin_cmd cid 16640 sqid 0 opc 0x6\n PC=0000000000000200 X00=7\n')
        self.assertEqual(check_commands(raw, enter, leave, 'foreign'),
                         {'admin_opcodes': [6], 'reads': [], 'writes': 0, 'flushes': 0})
        for bad in (raw+'pci_nvme_read late\n', raw.replace('opc 0x6', 'opc 0x1'),
                    raw.replace(' PC=0000000000000200', 'pci_nvme_flush_ns foreign\n PC=0000000000000200')):
            with self.assertRaises(ValueError):
                check_commands(bad, enter, leave, 'foreign')

    def test_link_owner_and_fixed_readback_sizes(self):
        arc = '/fixture/libDenaliVirtRo.a'
        text = ''.join(f'[{i}] {arc}({obj}.o)\n'
                       for i, obj in enumerate(('nvme_ro', 'fixture', 'virt_nvme'), 1))
        text += ''.join(f'0x1000 0x{size:x} [{i}] _{name}\n' for size, i, name in (
            (40,1,'denali_ro_scan'), (40,3,'denali_ro_start'), (16,2,'denali_composite_guid'),
            (256,2,'denali_composite_entries'), (4096,2,'denali_composite_nxsb')))
        validate_map(text, arc)
        for bad in (text.replace('0x1000 [2] _denali_composite_nxsb', '0x2000 [2] _denali_composite_nxsb'),
                    text.replace('[1] _denali_ro_scan', '[2] _denali_ro_scan'), text.replace('fixture.o', 'other.o')):
            with self.assertRaises(ValueError):
                validate_map(bad, arc)
