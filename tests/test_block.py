"""Trace grammar and the isolation boundary between the two TCG experiments."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import block
import nvme


class Block(unittest.TestCase):
    def test_no_publication_on_rejection(self):
        early = [(1, 144, 144, 0), (2, 0, 0, 1)]
        late = [early[0], (2, 1, 4096, 0), (3, 0, 0, 0), (4, 0, 1, 5)]
        for case, rows in [('bad-policy', early), ('bad-table', early), ('bad-data', late)]:
            self.assertFalse(block.verify_reads(rows, case)[1])
            for extra in [(5, 0, 4096, 0), (6, 2, 512, 0)]:
                with self.assertRaises(ValueError):
                    block.verify_reads([*rows, extra], case)

    def test_exact_page_coverage(self):
        start = [(1, 144, 144, 0), (2, 1, 4096, 0), (3, 0, 0, 0), (4, 0, 1, 0), (4, 4095, 1, 0), (5, 0, 4096, 0)]
        pages = [(4, 0, 1, 0), (4, 1, 1, 0)]
        done = (6, 2, 4096, 0)
        self.assertEqual(block.verify_reads(start+pages+[done], 'valid'), ([0, 4095, 0, 1], [(2, 4096)]))
        for reads in [[], [done], [*pages, (6, 2, 4095, 0)], [*pages, (6, 2, 4096, 1)], [pages[0], done],
                      [*pages[::-1], done], [*pages, done, pages[0]], [(4, 0, 1, 5), pages[1], done],
                      [*pages, done, (4, 4096, 1, 0), (6, 32768, 512, 0)]]:
            with self.assertRaises(ValueError):
                block.verify_reads(start+reads, 'valid')

    def test_bus_must_cover_whole_window(self):
        ops = ''.join(f'pci_nvme_admin_cmd cid {0x4100+i} sqid 0 opc {op:#x}\n'
                      for i, op in enumerate((6, 6, 5, 1)))
        for i, lba in enumerate((1, 2, 10, 18, 26, 131071, 131039, 131047, 131055, 131063, 32768)):
            size = 1 if i in (0, 5) else 8
            ops += (f'pci_nvme_io_cmd cid {0x5200+i} nsid 0x1 sqid 1 opc 0x2\n'
                    f'pci_nvme_read cid {0x5200+i} nsid 1 nlb {size} count {size*512} lba {lba:#x}\n')
        self.assertEqual(nvme.check_bus(ops, ops, 11, [0])['read_lba_count'][-1], (32768, 8))
        for wrong in [ops.replace('lba 0x8000', 'lba 0x8008'), ops.replace('sqid 1', 'sqid 0'),
                      ops.replace('nsid 0x1', 'nsid 0x2'), ops.replace('opc 0x2', 'opc 0x1'),
                      ops + 'pci_nvme_flush_ns ', ops + 'pci_nvme_write ', ops + 'pci_nvme_unexpected ',
                      ops[:ops.rindex('pci_nvme_read')]]:
            with self.assertRaises(ValueError):
                nvme.check_bus(wrong, wrong, 11, [0])
        with self.assertRaises(ValueError):
            nvme.check_bus(ops, ops, 0)

    def test_tcg_repeated_state_never_hides_io(self):
        pc = ' PC=0001 X00=1234\nX02=8765\n'
        io = 'pci_nvme_read cid 9\n'
        self.assertEqual(block.unique_entries(pc+pc+io+io+pc), pc+io+io+pc)
        self.assertEqual(block.unique_entries(pc+pc.replace('8765', '8764')), pc+pc.replace('8765', '8764'))
