"""Last-read controls and public projections; no private captures, QEMU or devices."""
import copy
import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import virt_late_evidence as evidence
import virt_late_io as io
import virt_late_ro as cold
import virt_late_trace as audit
import virt_late_verify as writer
from r0 import sha
from virt_detach_trace import Row


def row(key, *args):
    return Row(key, args+(0,)*(29-len(args))+(0x8000, 0x1000), 0x8000, 0x204)


class LastRead(unittest.TestCase):
    def test_only_second_tail_read_fails(self):
        ops, healthy = audit.groups('control')
        other, failed = audit.groups('late')
        self.assertEqual(ops, other)
        self.assertEqual(len(ops), 593)
        self.assertEqual(ops[333], (0, 0, 0))
        self.assertEqual([(cid, op, n) for cid, (op, lba, n) in enumerate(ops, 5) if lba <= 98304 < lba+n],
                         [(296, 2, 16), (597, 2, 16)])
        self.assertEqual(io.commit.END, 98304*512+8192)
        self.assertEqual(failed[:-3], healthy[:-1])
        self.assertEqual(failed[-3:], ["pci_nvme_err_aio cid 597 err 'Input/output error' status 0x281",
            'pci_nvme_enqueue_req_completion cid 597 cqid 1 dw0 0x0 dw1 0x0 status 0x281',
            'pci_nvme_err_req_status cid 597 nsid 1 status 0x281 opc 0x2'])
        self.assertEqual(io.CONFIG, {'control': '', 'late': io.RULE})
        self.assertIn('event = "write_aio"\nstate = "1"\nnew_state = "2"', io.RULE)
        self.assertIn('event = "read_aio"\nstate = "2"\niotype = "read"\nsector = "98304"\nerrno = "5"\nonce = "on"',
                      io.RULE)
        for unknown in ('clean', 'eio', 'latest', 'flush'):
            with self.assertRaises(ValueError):
                audit.groups(unknown)
            with self.assertRaises(ValueError):
                cold.recipe(ROOT, unknown)
        with self.assertRaises(ValueError):
            io.private(ROOT)
        with self.assertRaises(ValueError):
            writer.differences(bytes(8192), bytes(8192))

    def test_each_driver_caller_not_just_counts(self):
        rows, at = [], []
        for cid, (op, _, _) in enumerate(audit.groups('control')[0], 5):
            at.append(len(rows))
            if cid == 7:
                rows.append(row('_sp11_nvme_parse_gpt'))
                continue
            if op == 0:
                key = 'final.flush' if cid == 338 else 'setup.flush'
            elif op == 1:
                key = 'write.ret'
            elif cid in (5, 297, 304, 339):
                key = 'gpt.first'
            elif cid in (6, 298, 305, 340):
                key = 'gpt.last'
            elif 8 <= cid <= 39:
                key = 'gpt.scan'
            elif cid == 299:
                key = 'store.read'
            else:
                key = 'initial.read' if cid <= 296 else 'final.read'
            rows.extend([row((io.FLUSH, audit.WRITE, io.READ)[op]), row(key)])
        audit.continuations(rows, at)
        for i, j in ((5, 6), (296, 597), (298, 299), (301, 338), (39, 40)):
            a, b = (at[cid-5]+1 for cid in (i, j))
            wrong = rows.copy()
            wrong[a], wrong[b] = wrong[b], wrong[a]
            with self.subTest(i=i, j=j), self.assertRaises(ValueError):
                audit.continuations(wrong, at)
        for wrong in (at[:2]+at[3:], at+[at[-1]], at[:-1]):
            with self.assertRaises(ValueError):
                audit.continuations(rows, wrong)

    def test_failure_is_after_successful_apfs_and_flush(self):
        for case in io.CASES:
            failure = case == 'late'
            state = [(1, 1, 0, 292), (2, 3, int(failure), 49), (3, 34, 3, 1)]
            notes = audit.feedback.TRANSITIONS['eio' if failure else 'clean']
            rows = []
            for event, sample in zip(state, notes, strict=True):
                rows.extend([row(io.commit.EVENT, *event), row('_cycle_observe', *event), row(audit.NOTIFY, *sample)])
            self.assertEqual(audit.transitions(rows, case), list(map(list, state)))
            for i, entry in enumerate(rows):
                for changed in ([], [entry, entry], [entry._replace(regs=(0,)+entry.regs[1:])]):
                    with self.subTest(case=case, entry=i), self.assertRaises(ValueError):
                        audit.transitions(rows[:i]+changed+rows[i+1:], case)
            for wrong in (rows[0:3]+rows[6:]+rows[3:6], rows[:-1]+[rows[-1]._replace(sp=0x9000)],
                          rows[:-1]+[rows[-1]._replace(psr=0x3c4)]):
                with self.assertRaises(ValueError):
                    audit.transitions(wrong, case)

    def test_two_failures_same_receipt_different_file(self):
        p = ROOT/'evidence/darwin-last-read-tcg.json'
        doc = json.loads(p.read_bytes())
        prior = json.loads(io.REF.read_bytes())
        self.assertEqual(doc['feedback_reference_sha256'], sha(io.REF))
        self.assertEqual(doc['host_control']['unarmed_errno'], [0, 0, 0])
        self.assertEqual(doc['host_control']['arm_on_first_read_errno'], [0, 5, 0])
        self.assertEqual(doc['injection'], io.RULE)
        for name, pin in doc['sources'].items():
            self.assertEqual(sha(ROOT/name), pin)
        for role, pin in [('writer', cold.PIN), ('reader', evidence.COLD_PIN)]:
            raw = (json.dumps(doc[role]['results'], indent=2, sort_keys=True)+'\n').encode()
            self.assertEqual(hashlib.sha256(raw).hexdigest(), pin)
            self.assertEqual(doc[role]['verified_sha256'], pin)
        self.assertEqual(doc['reader']['results']['source'], cold.PIN)
        self.assertEqual(doc['writer']['results']['efi'], prior['writer']['results']['efi'])
        delta = doc['writer']['results']['comparison']
        self.assertEqual(delta['changed_logical_pages'], [178, 181, 184])
        self.assertIs(delta['user_page_identical'], True)
        for diff in delta['metadata'].values():
            self.assertEqual(diff['different_bytes'], diff['checksum_bytes']+diff['outside_live_records']+
                             diff['time_field_bytes'])
        arms = doc['writer']['results']['boots']
        readers = doc['reader']['results']['boots']
        cold.compare(readers, arms)
        self.assertNotEqual(arms['late']['output'], arms['control']['output'])
        self.assertEqual(arms['late']['query_results'], prior['writer']['results']['boots']['eio']['query_results'])
        self.assertIs(prior['reader']['results']['boots']['eio']['saved'], False)
        self.assertEqual(prior['reader']['results']['boots']['eio']['selected_xid'], 4)
        for key in ('hardware_execution', 'usb_staged', 'install_ready', 'erase_authorized', 'power_loss_test',
                    'flush_failure_injected', 'reset_after_error_tested', 'successor_published', 'guest_shutdown',
                    'unmount_result_modified', 'reader_write_fence_armed', 'writable_cold_resume'):
            self.assertIs(doc[key], False)
        for case in io.CASES:
            ok = case == 'control'
            result = arms[case]
            self.assertEqual(result['query_results'], [1, 2, 2] if ok else [1, 3, 3])
            self.assertEqual(result['vfs_returns']['_unmount'], 0)
            self.assertEqual(result['ramblock_errors'], 0)
            self.assertEqual(readers[case]['bytes_verified'], 4096)
            self.assertTrue(readers[case]['saved'] and readers[case]['eof'])
            for name, wrong in {'driver_returns': 593, 'inline_header_cid': 6, 'final_reads_ok': 259-int(ok),
                                'cid597_status': 0x280, 'cid597_signed_w0': -1, 'cid338_status': 0x281,
                                'cid296_status': 0x281, 'ramblock_errors': 8, 'flushes': 2, 'out_digest': not ok,
                                'completed_writes_ok': 33, 'reported_checked': not ok, 'ticket_events': [],
                                'store_events': [], 'successor_published': True, 'syscall': 274,
                                'bus_master_disabled': False, 'query_results': [1, 1, 1]}.items():
                copy_arms = copy.deepcopy(arms)
                copy_arms[case][name] = wrong
                with self.subTest(case=case, writer=name), self.assertRaises(ValueError):
                    writer.compare(copy_arms)
            for name, wrong in {'input': '', 'selected_xid': 4, 'bytes_verified': 4095, 'temporary': True,
                                'eof': False, 'saved': False, 'writes': 1, 'flushes': 1, 'read_only': False,
                                'qemu_pid': result['qemu_pid'], 'unmount_flags': 1}.items():
                copies = copy.deepcopy(readers)
                copies[case][name] = wrong
                with self.subTest(case=case, reader=name), self.assertRaises(ValueError):
                    cold.compare(copies, arms)
