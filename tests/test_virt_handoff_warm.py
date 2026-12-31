"""A healthy RESET request alone is not the next firmware boot or storage takeover."""
import copy
import json
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import virt_handoff_warm as warm

PATH = ROOT/'evidence/darwin-handoff-warm-tcg.json'
LINKS = [[0, 1], [1, 2], [2, 3]]
LOCAL = warm.LEDGER.is_dir() and os.geteuid() != 0


class HandoffWarm(unittest.TestCase):
    def setUp(self):
        self.doc = json.loads(PATH.read_bytes())
        self.sequence = self.doc['boots']
        self.results = json.loads(warm.SOURCE.read_bytes())['results']

    def test_one_old_process_three_warm_handoffs_no_fourth(self):
        self.assertEqual(warm.sha(PATH), 'b4c71a555084edb57840018ac7f60656b457c34c3d81623ed0f48a2b6bb09f85')
        self.assertEqual(warm.sha(Path(warm.__file__)), self.doc['observer_sha256'])
        self.assertEqual(self.doc['source_sha256'], warm.sha(warm.SOURCE))
        self.assertEqual(self.doc['logs'], self.results['logs'])
        self.assertEqual(self.doc['qemu_pid'], self.results['qemu_pid'])
        self.assertEqual(warm.transitions(self.sequence, self.results), LINKS)
        self.assertEqual(self.doc['reset_to_next_firmware_and_media'], LINKS)
        self.assertEqual([r['first_write_cid'] for r in self.sequence], [300, 327, 331, 330])
        self.assertEqual([r['power'] for r in self.sequence], ['RESET']*3+['OFF'])
        self.assertEqual(sum(r['submitted_io'] for r in self.sequence), 2405)
        self.assertEqual(sum(r['submitted_writes'] for r in self.sequence), 93)
        self.assertEqual(sum(r['cpu_rows'] for r in self.sequence), 5046)
        for key in ('per_cid_completions_traced', 'per_cid_returns_traced', 'next_boot_after_off', 'reset_cut_injected',
                    'writable_cold_resume', 'physical_power_loss', 'hardware_execution', 'usb_staged', 'install_ready',
                    'erase_authorized'):
            self.assertIs(self.doc[key], False)

    def test_truncation_and_independent_sender_receiver_failures(self):
        seq = self.sequence
        for malformed in (seq[::-1], seq+seq[:1], *[seq[:i]+seq[i+1:] for i in range(4)], [seq[0], *seq[:3]]):
            with self.assertRaises(ValueError):
                warm.transitions(malformed, self.results)
        for i in range(3):
            for k, bad in (('power', 'OFF'), ('published_generation', None), ('stop_receipt_row', 5000),
                           ('terminal_hvc_row', 0), ('event_row', 0), ('finish_entry_row', 0)):
                with self.subTest(i=i, sender=k), self.assertRaises(ValueError):
                    warm.transitions(seq[:i]+[seq[i] | {k: bad}]+seq[i+1:], self.results)
            for k in ('generation', 'firmware_reads', 'initial_reads', 'fence_entry_row', 'fence_success_receipt_row',
                      'first_pid1_row', 'first_write_row', 'first_write_cid', 'submitted_writes'):
                with self.subTest(i=i, receiver=k), self.assertRaises(ValueError):
                    warm.transitions(seq[:i+1]+[seq[i+1] | {k: 0}]+seq[i+2:], self.results)
            for case, field, bad in ((seq[i]['case'], 'controller_stopped', False), (seq[i]['case'], 'events', [[0]]),
                                     (seq[i+1]['case'], 'events', [[0]]), (seq[i+1]['case'], 'claim', '0'*64),
                                     (seq[i+1]['case'], 'input', '0'*64)):
                changed = copy.deepcopy(self.results)
                changed['boots'][case][field] = bad
                with self.subTest(i=i, case=case, field=field), self.assertRaises(ValueError):
                    warm.transitions(seq, changed)
        with self.assertRaises(ValueError):
            warm.transitions(seq[:-1]+[seq[-1] | {'published_generation': 4}], self.results)

    @unittest.skipUnless(LOCAL, 'requires original four-boot private records')
    def test_private_archive_matches_with_no_restaging(self):
        with (patch.object(warm.ticket, 'recipe', side_effect=AssertionError('no EFI rebuild')),
              patch.object(warm.ticket, 'capture', side_effect=AssertionError('no VM'))):
            self.assertEqual(warm.evidence().encode(), PATH.read_bytes())

    @unittest.skipUnless(LOCAL, 'requires original four-boot private records')
    def test_pci_closure_psci_and_cid_in_their_own_windows(self):
        warm.original()
        d = warm.LEDGER
        serial = (d/'serial.log').read_bytes().decode('ascii', 'replace').replace('\r', '')
        boots = warm.power.split_reset(serial, (d/'cpu.log').read_text(), rolling=True)
        log, cpu = boots[1]
        rec = json.loads((d/'run.json').read_bytes())
        inputs = rec['inputs']
        _, s, pcs = inputs
        rows = warm.trace.rows(cpu, s, pcs)
        early, *parts = cpu.split(' PC=')
        self.assertEqual(warm.inspect('reopen', log, cpu, inputs) | {'case': 'reopen'}, self.sequence[1])
        with self.assertRaises(ValueError):
            warm.firmware(log, early, 2)
        with self.assertRaises(ValueError):
            warm.firmware(log, early.replace(warm.ARM+'0x2', warm.ARM+'0x3'), 1)
        for pos in range(len(rows)-8, len(rows)):
            altered = rows.copy()
            altered[pos] = rows[pos]._replace(regs=(*rows[pos].regs[:-1], rows[pos].regs[30]+4))
            with self.subTest(position=pos), self.assertRaises(ValueError):
                warm.final(altered, parts, 1)
        for pos, text in ((-3, warm.ARM), (-1, 'arm_psci_call')):
            changed = parts.copy()
            changed[pos] = parts[pos].replace(text, 'missing')
            with self.assertRaises(ValueError):
                warm.final(rows, changed, 1)
        # Keep the complete bus stream in order; only move one CID pair across its CPU boundary.
        for cid in (7, 296, 327, 612):
            name = f'pci_nvme_io_cmd cid {cid} '
            idx, = [i for i, part in enumerate(parts) if name in part]
            left, command = parts[idx].split(name)
            changed = parts.copy()
            changed[idx-1] += name+command
            changed[idx] = left
            altered = ' PC='.join([early, *changed])
            self.assertEqual(warm.trace.traffic(altered), warm.trace.traffic(cpu))
            with self.subTest(cid=cid), self.assertRaisesRegex(ValueError, 'unmatched driver|unexpected PCI'):
                warm.inspect('reopen', log, altered, inputs)
