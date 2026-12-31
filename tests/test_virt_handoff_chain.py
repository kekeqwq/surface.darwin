"""Replay only: no new guest, device access or changes to either private ledger."""
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import virt_handoff_chain_get_evidence as evidence
import virt_handoff_chain_verify as verify
from virt_handoff_chain_verify import bus, ctrl, get, ticket, vfs

PRIVATE = os.geteuid() != 0 and all((p/'run.json').is_file() for p in (verify.CONTROL, verify.LEDGER))
PIN = '366a13b5ae3b39165e4eca346a1dd0269bd90705a357c94a4432da1ca4a079bc'


def flip(rows, index, reg):
    copy = rows.copy()
    regs = list(copy[index].regs)
    regs[reg] ^= 1
    copy[index] = copy[index]._replace(regs=tuple(regs))
    return copy


class Published(unittest.TestCase):
    def test_independent_captures_and_limits(self):
        self.assertEqual(evidence.sha(evidence.REPORT), PIN)
        raw = evidence.REPORT.read_bytes()
        doc = json.loads(raw)
        self.assertEqual(verify.encoded(doc), raw)
        self.assertEqual(doc['comparison'], evidence.compare(doc['control'], doc['get']))
        self.assertEqual(doc['xnu_cut_reference_sha256'], evidence.sha(ctrl.REFERENCE))
        self.assertEqual(doc['preflight_reference_sha256'], evidence.sha(ctrl.xnu.REFERENCE))
        for path, pin in doc['sources'].items():
            self.assertEqual(evidence.sha(ROOT/path), pin, path)
        for key in ('host_restage', 'no_reboot', 'instruction_plugin', 'writable_cold_resume', 'cold_mount_tested',
                    'physical_power_loss', 'usb_staged', 'hardware_execution', 'install_ready', 'erase_authorized'):
            self.assertIs(doc[key], False)
        for value in (b'put ', b'serial_tx', b'/Users/', b'boot.id', b'ledger-chain-', b'build/', b'random-seed'):
            self.assertNotIn(value, raw)
        for role in ('get', 'control'):
            case = doc[role]
            self.assertTrue(case['second_firmware_boot'] and case['next_generation_takeover'])
            self.assertFalse(case['receiver_normal_shutdown'])
            self.assertEqual(case['host_signal'], 'SIGTERM')
            self.assertEqual(case['sender']['ticket_events'][-1], [3, 0, 1, 1])
            self.assertEqual(case['receiver']['ticket_events'][0], [1, 1, 2, 292])
            self.assertEqual(case['sender']['candidate_sha256'], case['receiver']['claim_sha256'])
            self.assertEqual(case['sender']['preflight_status'], [2])
            self.assertEqual(case['receiver']['job_exit'], 23)
            self.assertEqual(case['bitmap_pages'], [31, 56 if role == 'get' else 31])
            self.assertEqual(case['graphs']['receiver']['xid'], 8 if role == 'get' else 6)
            self.assertIs(case['receiver']['normal_unmount'], role == 'get')

    def test_no_splicing_or_upgrading_a_fence_to_a_write(self):
        report = json.loads(evidence.REPORT.read_bytes())
        a, b = report['control'], report['get']
        for wrong in (a | {'receiver': b['receiver']}, a | {'receiver_first_write_observed': True},
                      a | {'sender': b['sender']}, a | {'psci': b['psci'][:5]+b['psci'][6:]},
                      a | {'efi': b['efi']}, a | {'qemu_pid': b['qemu_pid']}):
            with self.assertRaises(ValueError):
                evidence.compare(wrong, b)

    def test_plan_accounts_for_reused_bitmap_pages_and_inline_header(self):
        control, labels = bus.receiver_plan(False)
        ops, returns = bus.receiver_plan(True)
        self.assertEqual(control, ops[:318])
        self.assertEqual(labels, returns[:318])
        self.assertEqual(returns.count('inline'), 1)
        self.assertEqual((returns[2], ops[2]), ('inline', (2, 1, 1)))
        self.assertEqual(ops[:292], ctrl.commit.prefix_ops())
        self.assertTrue(all(code == 2 for code, _, _ in ops[:322]))
        self.assertEqual(ops[322], (1, 33976, 16))
        self.assertEqual(ops[322:348].count((1, ctrl.commit.FIRST+8, 8)), 12)
        self.assertEqual(ops[348], (0, 0, 0))
        self.assertEqual(ops[349:], control[:2]+control[35:292])
        self.assertEqual(len(bus.transactions(ops)), 612)
        with self.assertRaises(ValueError):
            bus.receiver_plan('get')


@unittest.skipUnless(PRIVATE, 'fixed two-boot private captures')
class Archive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rec = json.loads((verify.LEDGER/'run.json').read_bytes())
        cls.report, cls.s, cls.pcs = cls.rec['inputs']
        cls.cpu = (verify.LEDGER/'cpu.log').read_text()
        cls.first, cls.second, cls.r1, cls.r2 = verify.boots(cls.cpu, cls.s, cls.pcs)
        cls.before = ctrl.prior.store.read_snapshot(verify.LEDGER/'sender.zlib')
        cls.after = ctrl.prior.store.read_snapshot(verify.LEDGER/'snapshot.zlib')

    def test_replay_is_read_only_and_reproducible(self):
        with (patch.object(subprocess, 'Popen', side_effect=AssertionError()),
              patch.object(ctrl, 'stage', side_effect=AssertionError()),
              patch.object(get, 'collect', side_effect=AssertionError()),
              patch.object(ctrl.c2, 'DataMedium', side_effect=AssertionError()),
              patch.object(Path, 'write_bytes', side_effect=AssertionError())):
            self.assertEqual(verify.encoded(evidence.evidence()), evidence.REPORT.read_bytes())
        for key in ('CONTROL_RECEIPT', 'GET_RECEIPT', 'CONTROL_DRIVER', 'GET_DRIVER'):
            with self.subTest(key=key), patch.object(verify, key, '0'*64), self.assertRaises(ValueError):
                verify.qualify(readback=key.startswith('GET'))

    def test_missing_duplicate_or_interrupted_reset(self):
        reset = ctrl.sender.RESET+'\n'
        self.assertTrue(self.first.endswith(reset))
        for replacement in ('', reset*2, reset+'unexpected\n'):
            with self.assertRaises(ValueError):
                verify.boots(self.cpu.replace(reset, replacement), self.s, self.pcs)
        with self.assertRaises(ValueError):
            verify.boots(self.first, self.s, self.pcs)

    def test_no_cross_process_checkpoint(self):
        raw = (verify.LEDGER/'serial.log').read_bytes().rpartition(ctrl.BANNER)[0]
        checkpoint = self.rec['execution']['sender_prefix']
        other = json.loads((verify.CONTROL/'run.json').read_bytes())['execution']['sender_prefix']
        for key in checkpoint:
            with self.subTest(key=key), self.assertRaises(ValueError):
                verify.prefix_check(self.first, raw, checkpoint | {key: other[key] if key != 'serial_length' else 0}, self.s)

    def test_finish_success_must_match_the_caller(self):
        for reg in (0, 29, 30):
            with self.subTest(reg=reg), self.assertRaises(ValueError):
                verify.shutdown(self.first, flip(self.r1, -2, reg), self.s, self.pcs)

    def test_claim_generation_fence_and_caller(self):
        i = next(i for i, r in enumerate(self.r2) if r.key == ticket.IN)
        for offset, reg in ((0, 0), (1, 1), (1, 2), (1, 3), (2, 1), (2, 3), (3, 0), (3, 29), (3, 30), (4, 2)):
            with self.subTest(offset=offset, reg=reg), self.assertRaises(ValueError):
                bus.fence(flip(self.r2, i+offset, reg), self.before, 1)
        with self.assertRaises(ValueError):
            bus.fence(self.r2, self.after, 1)
        with self.assertRaises(ValueError):
            bus.candidate(self.r2, self.before, 1, 581)

    def test_first_write_requires_a_completion_within_the_call(self):
        parts = self.second.split(' PC=')
        i = next(i for i, r in enumerate(self.r2, 1) if r.key == ctrl.late.WRITE)
        completion = bus.transactions(bus.receiver_plan(True)[0])[326][-1]+'\n'
        self.assertIn(completion, parts[i])
        for replacement in ('', completion*2, completion.replace('status 0x0', 'status 0x1'), 'moved'):
            edited = parts.copy()
            if replacement == 'moved':
                # Preserve the complete ordered PCI log but attach the CID to the wrong CPU record.
                edited[i] = edited[i].replace(completion, '')
                edited[i+1] += completion
                self.assertEqual(bus.pci(' PC='.join(edited)), bus.pci(self.second))
            else:
                edited[i] = edited[i].replace(completion, replacement)
            with self.assertRaises(ValueError):
                bus.controller(' PC='.join(edited), self.r2, self.s, self.before, self.after, 'get')

    def test_first_write_driver_and_store_must_both_succeed(self):
        i = next(i for i, r in enumerate(self.r2) if r.key == ctrl.late.WRITE)
        # The expected continuation is in the callee's entry LR. Check the restored frame at return.
        for offset, reg in ((-1, 2), (-1, 30), (0, 1), (0, 2), (0, 30), (1, 0), (1, 29), (2, 0), (2, 29)):
            with self.subTest(offset=offset, reg=reg), self.assertRaises(ValueError):
                bus.controller(self.second, flip(self.r2, i+offset, reg), self.s, self.before, self.after, 'get')

    def test_unmount_is_not_the_whole_boot(self):
        result = vfs.unmount(self.r2, self.s)
        self.assertEqual(sum(r.key == 'direct.ret' for r in self.r2), 43)
        self.assertEqual(result['direct_returns'], [0]*17)
        self.assertEqual((result['direct_reads'], result['direct_writes']), (3, 14))
        start = next(i for i, r in enumerate(self.r2) if r.key == '_unmount')
        for key, reg in (('mac.ret', 0), ('_safedounmount', 1), ('_VFS_SYNC', 1), ('_VFS_UNMOUNT', 0),
                         ('direct.ret', 0), ('commit.b', 0), ('unmount.ret', 0), ('safe.ret', 0), ('syscall.ret', 0)):
            i = next(i for i, r in enumerate(self.r2) if i >= start and r.key == key)
            with self.subTest(key=key), self.assertRaises(ValueError):
                vfs.unmount(flip(self.r2, i, reg), self.s)

    def test_readback_and_feedback_are_independent(self):
        start = next(i for i, r in enumerate(self.r2) if r.key == 'init_receipt' and r.rc == 96)
        reads = [i for i, r in enumerate(self.r2) if i > start and r.key == 'syscall.ret']
        for i in reads[:8]:
            with self.assertRaises(ValueError):
                vfs.reopen(flip(self.r2, i, 0), self.s)
        for i, r in enumerate(self.r2):
            if r.key in (ctrl.audit.NOTIFY, ticket.EVENT, ctrl.commit.EVENT):
                with self.assertRaises(ValueError):
                    verify.receiver_events(flip(self.r2, i, 2), True)

    def test_no_unaccounted_overlay_change(self):
        token = self.rec['serial_tx'][1].removeprefix('put ')
        altered = bytearray(self.after)
        altered[ctrl.commit.START+500*ctrl.commit.PAGE] ^= 1
        with self.assertRaisesRegex(ValueError, 'without corresponding write'):
            verify.media(self.before, bytes(altered), token, readback=True)
        with self.assertRaises(ValueError):
            verify.media(self.before, self.after, token, readback=False)
