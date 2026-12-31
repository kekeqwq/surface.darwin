"""Separate an I/O submission from its completion and a claim refusal from a RO APFS mount."""
import copy
import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import data
import virt_barrier as barrier
import virt_checkpoint_io as fault
import virt_recover as reader
from r0 import sha

IO = json.loads(reader.FAULT_REF.read_bytes())
RO = json.loads((ROOT/'evidence/darwin-checkpoint-ro-tcg.json').read_bytes())


class Checkpoint(unittest.TestCase):
    def test_provenance(self):
        self.assertEqual(sha(reader.FAULT_REF), reader.FAULT_PIN)
        self.assertEqual(sha(reader.READER_REF), reader.READER_PIN)
        self.assertEqual(RO['reader_reference_sha256'], reader.READER_PIN)
        self.assertEqual(RO['results']['source'], reader.FAULT_PIN)
        self.assertEqual(IO['baseline'], reader.PIN)
        self.assertEqual(IO['injection'], fault.CONFIG)
        self.assertEqual(IO['diagnostic'], fault.DIAGNOSTIC)
        for doc in (IO, RO):
            raw = json.dumps(doc['results'], indent=2, sort_keys=True)+'\n'
            self.assertEqual(hashlib.sha256(raw.encode()).hexdigest(), doc['verified_sha256'])
            self.assertFalse(any(doc[k] for k in ('install_ready', 'erase_authorized', 'physical_power_loss',
                                                   'hardware_execution', 'writable_cold_resume')))
        self.assertFalse(IO['torn_write'] or RO['write_fence_armed'])
        self.assertTrue(RO['host_supplies_pinned_read_only_claim'])
        self.assertEqual(RO['serial_tx'], reader.TX)
        self.assertEqual(RO['probe'], sha(ROOT/'probe/virt_recover.inc'))
        self.assertEqual(RO['ramblock_mode'], 1)
        fault.compare(IO['results']['boots'])

    def test_cid_completion_and_no_publication(self):
        for case in fault.CASES:
            rows = list(fault.expected_bus(case))
            body = '\n'.join(rows)
            actual = fault.bus(case, '', body)
            self.assertEqual(actual[-1], (1, 32800, 8))
            self.assertEqual(actual+[(1, 32776, 8)], barrier.commands(case))
            self.assertEqual(sum(op == 1 for op, _, _ in actual), 19)
            self.assertEqual(sum('enqueue_req_completion' in line and 'status 0x280' in line for line in rows), 1)
            self.assertEqual(barrier.program_path(case, failed_pair=True).count('_sp11_nvme_write'), 15)
            for bad in (rows[:-1], rows[:-3]+rows[-2:], rows+rows[-3:], rows+rows[-10:-6], rows[:-4]+rows[-3:],
                        rows[:-2]+rows[-2:][::-1], list(data.bus_lines(barrier.commands(case)))):
                with self.assertRaises(ValueError):
                    fault.bus(case, '', '\n'.join(bad))
            for old, new in (('cid 322', 'cid 321'), ('status 0x280', 'status 0x0'), ('0x8020', '0x8008'),
                             ('Input/output error', 'Other'), ('count 4096 lba 0x8020', 'count 512 lba 0x8020')):
                self.assertIn(old, body)
                with self.assertRaises(ValueError):
                    fault.bus(case, '', body.replace(old, new, 1))
            with self.assertRaises(ValueError):
                fault.bus(case, 'pci_nvme_write', body)
            with self.assertRaises(ValueError):
                barrier.check_bus(case, '', body)
        for name in ('file', 'control', 'unknown'):
            with self.assertRaises(ValueError):
                barrier.program_path(name, failed_pair=True)
            with self.assertRaises(ValueError):
                list(fault.expected_bus(name))

    def test_writer_and_cold_refusal(self):
        boots = IO['results']['boots']
        for mode, name in enumerate(fault.CASES, 2):
            cold = name+'-cold'
            for arm, values in ((name, {'commands': 319, 'completed_writes_ok': 19, 'submitted_writes': 18, 'status': 0,
                                        'failed_cid': 321, 'failed_lba': 32776, 'overlay_pages': 18, 'map_xid': 4,
                                        'nxsb_page2_xid': 5, 'block0': barrier.PAIR, 'successor_published': True,
                                        'receipts': [[102, mode, 1, 1], [103, mode, 1, 5]], 'ioctls': []}),
                                (cold, {'writes': 1, 'flushes': 1, 'reads': 291, 'controller_stopped': False,
                                        'output': boots[name]['input'], 'qemu_pid': boots[name]['qemu_pid'],
                                        'store_events': [[1, 2, 0, 292], [2, 6, 0, 0], [3, 0, 0, 1]]})):
                for key, bad in values.items():
                    changed = copy.deepcopy(boots)
                    changed[arm][key] = bad
                    with self.subTest(arm=arm, key=key), self.assertRaises(ValueError):
                        fault.compare(changed)

    def test_actual_selection_and_readonly_preload(self):
        text = RO['selection']+'\n'+RO['stable']+'\n'
        readers = RO['results']['boots']
        self.assertEqual(set(readers), set(reader.FAULTS))
        self.assertEqual(len({r['qemu_pid'] for r in readers.values()}), 2)
        for case, row in readers.items():
            writer = case.removeprefix('fault-')
            self.assertEqual(IO['results']['boots'][writer]['output'], row['input'])
            self.assertEqual(row['input'], row['output'])
            self.assertEqual((row['largest_xid'], row['selected_xid'], row['best_at']), (5, 4, 7))
            self.assertEqual(reader.selection(text, case), 4)
            self.assertTrue(row['read_only'])
            self.assertFalse(any(row[k] for k in ('writes', 'flushes', 'saved', 'temporary', 'bytes_verified',
                                                   'ram_read', 'eof', 'unmount_flags')))
            self.assertEqual((row['overlay_pages'], row['residual_data_page'], row['reads']), (17, 176, 304))
            self.assertEqual(row['store_events'], [[1, 2, 0, 292], [2, 6, 0, 0], [3, 0, 0, 1]])
            self.assertEqual(row['preload'], [list(p) for p in reader.ranges(case)])
            self.assertEqual(reader.ranges(case)[2], (3, 1))
            self.assertEqual(reader.ranges(writer)[2], (3, 2))
            for bad in (text.replace('largest xid 5', 'largest xid 4'), text.replace('4 @ 7', '5 @ 1'),
                        text.replace('disk1', 'disk0'), text+text, text.replace('data 10', 'data 14')):
                with self.assertRaises(ValueError):
                    reader.selection(bad, case)
            with self.assertRaises(ValueError):
                reader.selection(text, writer)
            prefix = reader.commit.prefix_ops()
            for arm in (case, writer):
                preload = [(2, reader.commit.FIRST+p*8, n*8) for p, n in reader.ranges(arm)]
                bus = '\n'.join(data.bus_lines(prefix+prefix[:2]+preload+prefix[:2]))
                if arm == case:
                    self.assertEqual(reader.bus(case, '', bus, ''), 304)
                else:
                    with self.assertRaises(ValueError):
                        reader.bus(case, '', bus, '')
                with self.assertRaises(ValueError):
                    reader.bus(case, '', bus, 'pci_nvme_read')
