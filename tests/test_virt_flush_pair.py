"""Public replay pins and negative controls for the separate four-guest Flush run."""
import copy
import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import virt_flush_evidence as evidence
import virt_flush_io as io
import virt_flush_ro as cold
import virt_flush_verify as writer
from r0 import sha


class LastFlushPair(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((ROOT/'evidence/darwin-last-flush-tcg.json').read_bytes())
        cls.arms = cls.doc['writer']['results']['boots']
        cls.readers = cls.doc['reader']['results']['boots']

    def test_pins_and_scope(self):
        doc = self.doc
        for name, pin in doc['sources'].items():
            self.assertEqual(sha(ROOT/name), pin)
        for role, pin in [('writer', cold.PIN), ('reader', evidence.COLD_PIN)]:
            raw = (json.dumps(doc[role]['results'], indent=2, sort_keys=True)+'\n').encode()
            self.assertEqual(hashlib.sha256(raw).hexdigest(), pin)
            self.assertEqual(doc[role]['verified_sha256'], pin)
        self.assertEqual(doc['reader']['results']['source'], cold.PIN)
        prior = json.loads(io.REFERENCE.read_bytes())
        self.assertEqual(doc['writer']['results']['efi'], prior['writer']['results']['efi'])
        self.assertEqual(doc['host_command_exit_codes'], writer.CONTROL)
        self.assertEqual(doc['injection'], io.RULE)
        self.assertEqual(doc['failed_pilot_sha256'], sha(evidence.PILOT))
        self.assertEqual(doc['last_read_reference_sha256'], sha(io.REFERENCE))
        self.assertEqual(doc['reader_tx'], ['df', 'get', 'df', 'job', 'ticks'])
        self.assertTrue(cold.SLOT.endswith(',readonly=on'))
        for name in ('pilot_used_as_arm', 'power_loss_test', 'torn_write', 'successor_published', 'guest_shutdown',
                     'reader_write_fence_armed', 'reset_after_error_tested', 'hardware_execution', 'usb_staged',
                     'install_ready', 'erase_authorized', 'writable_cold_resume', 'production_error_propagation'):
            self.assertIs(doc[name], False)
        self.assertIs(doc['flush_failure_injected'], True)
        self.assertEqual(doc['fault']['terminal_bus_sha256'],
                         hashlib.sha256('\n'.join(writer.audit.TERMINAL).encode()).hexdigest())
        self.assertEqual(doc['fault']['previous_successful_flush_cids'], [301, 303])
        self.assertEqual(self.arms['flush']['query_results'], prior['writer']['results']['boots']['late']['query_results'])
        self.assertEqual(self.arms['flush']['final_reads'], 0)
        self.assertEqual(prior['writer']['results']['boots']['late']['final_reads'], 259)
        self.assertEqual(self.arms['flush']['submitted_writes'], self.arms['control']['submitted_writes'])
        self.assertNotEqual(self.arms['control']['output'], self.arms['flush']['output'])
        delta = doc['writer']['results']['comparison']
        self.assertIs(delta['user_page_identical'], True)
        self.assertEqual(delta['changed_logical_pages'], [178, 181, 184])
        totals = tuple(sum(v[k] for v in delta['metadata'].values()) for k in
                       ('different_bytes', 'checksum_bytes', 'time_field_bytes', 'outside_live_records'))
        self.assertEqual(totals, (92, 24, 44, 24))

    def test_failed_flush_is_not_an_unmount_error(self):
        writer.compare(self.arms)
        for case, r in self.arms.items():
            good = case == 'control'
            self.assertEqual(r['vfs_returns']['_unmount'], 0)
            self.assertEqual(r['ramblock_errors'], 0)
            self.assertEqual(r['flushes'], 3)
            self.assertEqual(r['flushes_ok'], 2+good)
            self.assertEqual(r['completed_writes_ok'], 34)
            self.assertEqual(r['query_results'], [1, 2, 2] if good else [1, 3, 3])
            self.assertEqual(r['commands'], 593 if good else 334)
            self.assertEqual(r['driver_returns'], r['commands']-1)
            for key, value in {'driver_returns': 334, 'inline_header_cid': 6, 'final_reads_ok': 258,
                               'cid296_status': 1, 'cid338_status': 0x281, 'cid338_signed_w0': -1,
                               'cid597_status': 0x281, 'cid597_signed_w0': -7, 'final_reads': 1, 'reads': 298,
                               'ramblock_errors': 8, 'flushes': 2, 'flushes_ok': 3-good, 'out_digest': not good,
                               'completed_writes_ok': 33, 'reported_checked': not good, 'ticket_events': [],
                               'store_events': [], 'successor_published': True, 'syscall': 274, 'unmount_flags': 1,
                               'bus_master_disabled': False, 'query_results': [1, 1, 1], 'sysctl': 159, 'logs': {},
                               'qemu_pid': self.arms['flush' if good else 'control']['qemu_pid']}.items():
                wrong = copy.deepcopy(self.arms)
                wrong[case][key] = value
                with self.subTest(case=case, key=key), self.assertRaises(ValueError):
                    writer.compare(wrong)

    def test_cold_file_not_inferred_from_bitmap(self):
        cold.compare(self.readers, self.arms)
        for case in io.CASES:
            self.assertEqual(self.readers[case]['selected_xid'], 6)
            self.assertEqual(self.readers[case]['bytes_verified'], 4096)
            self.assertEqual(self.readers[case]['ram_read'], [[1408, 8]])
            self.assertTrue(self.readers[case]['saved'] and self.readers[case]['eof'])
            for key, value in {'input': '', 'output': '', 'selected_xid': 4, 'largest_xid': 7, 'bytes_verified': 4095,
                               'temporary': True, 'eof': False, 'saved': False, 'writes': 1, 'flushes': 1,
                               'read_only': False, 'qemu_pid': self.arms[case]['qemu_pid'], 'unmount_flags': 1,
                               'ram_read': [[1320, 8]], 'reads_before_controller': 0, 'reads': 302}.items():
                wrong = copy.deepcopy(self.readers)
                wrong[case][key] = value
                with self.subTest(case=case, key=key), self.assertRaises(ValueError):
                    cold.compare(wrong, self.arms)
        with self.assertRaises(ValueError):
            cold.recipe(ROOT, 'latest')
