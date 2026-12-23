from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
from install_nvme_composite_xnu import check_commands, glue_source, validate_map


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

    def test_composite_window_is_a_distinct_link_and_trace_contract(self):
        source = (Path(__file__).resolve().parents[1]/'probe/virt_nvme.cpp').read_text()
        stock, window = glue_source(source, False), glue_source(source, True)
        self.assertIn('denali_ro_scan(&s.probe', stock)
        self.assertNotIn('denali_ro_scan', window)
        self.assertIn('denali_composite_open(&s.window, &bus)', window)
        self.assertIn('#include "nvme_composite_window_tcg.inc"', window)
        prefix = ('pci_nvme_admin_cmd firmware\n PC=0000000000000100 X00=0\n' + ''.join(
            f'pci_nvme_admin_cmd cid {16640+i} sqid 0 opc 0x{op:x}\n' for i, op in enumerate((6,6,5,1))))
        gpt_reads = [(1,1),(2,8),(10,8),(18,8),(26,8),(2000409263,1),
                     (2000409231,8),(2000409239,8),(2000409247,8),(2000409255,8),(2099200,8)]
        pages = [(2099200,8),(10078120,8)] + [(2099200+136*i,8) for i in range(2,38)]
        trace = prefix + ''.join(f'pci_nvme_io_cmd cid {20992+i} nsid 0x1 sqid 1 opc 0x2\n'
                                 f'pci_nvme_read cid {20992+i} nsid 1 nlb {n} count {512*n} lba 0x{lba:x}\n'
                                 for i,(lba,n) in enumerate(gpt_reads+pages)) + ' PC=0000000000000200 X00=0\n'
        self.assertEqual(check_commands(trace, 0x100, 0x200, 'valid', True)['reads'], gpt_reads+pages)
        with self.assertRaises(ValueError):
            check_commands(trace, 0x100, 0x200, 'valid')
        with self.assertRaises(ValueError):
            check_commands(trace.replace(f'lba 0x{10078120:x}', f'lba 0x{10078128:x}'), 0x100, 0x200, 'valid', True)

    def test_published_async_reads_after_result_are_audited(self):
        # Native matching jobs run after _denali_ro_result returns, so the
        # published audit must span the whole capture, not stop at the
        # publisher marker.
        enter, leave = 0x100, 0x200
        lbas = [(1, 1), (2, 8), (10, 8), (18, 8), (26, 8), (2000409263, 1),
                (2000409231, 8), (2000409239, 8), (2000409247, 8),
                (2000409255, 8), (2099200, 8)]
        admin = ''.join(f'pci_nvme_admin_cmd cid {16640+i} sqid 0 opc 0x{op:x}\n'
                        for i, op in enumerate((6, 6, 5, 1)))
        reads = ''.join(f'pci_nvme_io_cmd cid {20992+i} nsid 0x1 sqid 1 opc 0x2\n'
                        f'pci_nvme_read cid {20992+i} nsid 1 nlb {n} count {512*n} lba 0x{lba:x}\n'
                        for i, (lba, n) in enumerate(lbas))
        late = ''.join(f'pci_nvme_io_cmd cid {20992+len(lbas)+i} nsid 0x1 sqid 1 opc 0x2\n'
                       f'pci_nvme_read cid {20992+len(lbas)+i} nsid 1 nlb 8 count 4096 '
                       f'lba 0x{2099200+8*i:x}\n' for i in range(2))
        raw = ('pci_nvme_admin_cmd firmware\n PC=0000000000000100 X00=0\n' + admin + reads +
               ' PC=0000000000000200 X00=0\n' + late)
        result = check_commands(raw, enter, leave, 'valid', published=True)
        self.assertEqual([tuple(r) for r in result['reads']],
                         lbas + [(2099200 + 8 * i, 8) for i in range(2)])
        self.assertEqual((result['writes'], result['flushes']), (0, 0))
        with self.assertRaises(ValueError):
            check_commands(raw + 'pci_nvme_write late\n', enter, leave, 'valid', published=True)
        with self.assertRaises(ValueError):
            # A late read outside the bounded APFS extent is not a matching read.
            check_commands(raw.replace(f'lba 0x{2099200+8:x}', f'lba 0x{2099200+997366*8:x}'),
                           enter, leave, 'valid', published=True)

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
