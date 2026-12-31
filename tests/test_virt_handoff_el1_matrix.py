"""Check the full, separate diskless cohort. Never collect guests in a test."""
import json
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import virt_handoff_el1_replay as replay
from virt_handoff_el1_replay import LEDGER, OFF, RESET, build, io, matrix, pilot

REPORT = ROOT/'evidence/darwin-handoff-el1-tcg.json'
LOCAL = LEDGER.is_dir() and os.geteuid() != 0


class HandoffMatrix(unittest.TestCase):
    def test_public_contract_and_every_boundary(self):
        raw = REPORT.read_bytes()
        self.assertEqual(pilot.digest(raw), 'e2a8576c5f939787a89ba0340d58caca80bd01357b0d55d7cc760464df6d2920')
        doc = json.loads(raw)
        self.assertTrue(doc['complete_cut_matrix'])
        self.assertFalse(doc['pilot'])
        self.assertFalse(doc['verified_disk_qualification'])
        self.assertTrue(doc['raw_request_is_reset_prefix'])
        self.assertEqual(doc['exact_copy_duplicates'], 0)
        for k, value in pilot.scope().items():
            self.assertEqual(doc[k], value)
        for path, pin in doc['sources'].items():
            self.assertEqual(replay.sha(ROOT/path), pin)
        self.assertEqual((doc['cut_count'], doc['control_count'], doc['qemu_processes']), (32, 4, 36))
        self.assertEqual((doc['distinct_elf_selectors'], doc['independent_builds_per_rehearsal']), (35, 2))
        self.assertEqual((doc['file_set_sha256'], doc['verified_sha256']), (replay.SET, replay.VERIFIED))
        self.assertNotEqual(doc['file_set_sha256'], pilot.PIN)
        cases = {k: dict(zip(doc['columns'], v, strict=True)) for k, v in doc['cases'].items()}
        self.assertEqual(set(cases), set(io.CASES))
        self.assertEqual(len({c['pid'] for c in cases.values()}), 36)
        for i, name in enumerate(io.CASES[:32]):
            with self.subTest(index=i, name=name):
                c = cases[name]
                self.assertEqual(c['last_edge'], i)
                self.assertEqual(c['payload_stores'], min(19, max(0, i-1)))
                self.assertEqual(c['last_sender_sample_at_edge'], min(i, 24))
                self.assertIs(c['sender_valid_page_observed'], i >= 23)
                self.assertEqual(c['sender_command'], 2 if i < 25 else 0)
                self.assertIs(c['publication_event'], i >= 29)
                self.assertIs(c['finish_called'], True)
                self.assertEqual(c['finish_w0'], 1 if i >= 30 else None)
                self.assertEqual((c['psci'], c['el1_entries'], c['signal']), ([], 1, 'SIGTERM'))
                self.assertIs(c['receiver_validated_page'], False)
        self.assertEqual(cases['busy_tail']['finish_w0'], 0)
        self.assertIs(cases['late_not_ready']['finish_called'], False)
        self.assertIsNone(cases['late_not_ready']['finish_w0'])
        for k in ('request_only', 'reset'):
            c = cases[k]
            self.assertEqual(c['psci'], [RESET]+[OFF]*(k == 'reset'))
            self.assertEqual(c['el1_entries'], 1+(k == 'reset'))
            self.assertIs(c['receiver_validated_page'], k == 'reset')
            self.assertIsNone(c['signal'])
        self.assertEqual([len(doc['summary'][k]) for k in ('valid_page_without_psci',
                         'valid_sample_then_closed_without_psci', 'finish_success_without_psci')], [9, 7, 2])
        self.assertEqual(doc['observation_totals']['sampled_dwords'], 73*1024)
        self.assertEqual(doc['observation_totals']['el1_entries'], 37)
        for value in (b'/Users/', b'/nix/', b'/Volumes/', b'serial_tx', b'argv'):
            self.assertNotIn(value, raw)

    def test_reserve_before_guest_or_directory(self):
        with (patch.object(io, 'reserve', side_effect=ValueError('reserve')),
              patch.object(build, 'check_tools', side_effect=AssertionError('tool lookup')),
              patch.object(build, 'directory', side_effect=AssertionError('ledger')),
              patch.object(io.subprocess, 'Popen', side_effect=AssertionError('guest'))):
            with self.assertRaisesRegex(ValueError, 'reserve'):
                matrix.collect()
            with self.assertRaisesRegex(ValueError, 'reserve'):
                io.capture(None, None, None, 'reset')

    @unittest.skipUnless(LOCAL, 'private EL1 capture')
    def test_two_archived_builds_and_no_execution(self):
        with (patch.object(io.subprocess, 'Popen', side_effect=AssertionError('process')),
              patch.object(matrix, 'build_only', side_effect=AssertionError('build')),
              patch.object(io, 'capture', side_effect=AssertionError('capture'))):
            doc = replay.evidence(archive=True)
        self.assertEqual((json.dumps(doc, indent=2, sort_keys=True)+'\n').encode(), REPORT.read_bytes())
        record = json.loads((LEDGER/'build.json').read_bytes())
        self.assertIs(record['guest_executed_by_build'], False)
        self.assertEqual(record['cases_planned'], 36)
        baseline = (LEDGER/'a/arm-00.elf').read_bytes()
        for i, name in enumerate(io.CASES[:35]):
            with self.subTest(elf=i):
                first = LEDGER/'a'/f'arm-{i:02}.elf'
                second = LEDGER/'b'/first.name
                self.assertFalse(first.samefile(second))
                self.assertEqual(first.read_bytes(), second.read_bytes())
                self.assertEqual(first.read_bytes(), baseline[:0x10998]+bytes([i])+baseline[0x10999:])
                self.assertEqual(io.layout(first, name), record['elfs'][name])
                with self.assertRaises(ValueError):
                    io.layout(first, io.CASES[(i+1) % 35])
        elf = LEDGER/'a/arm-32.elf'
        data = elf.read_bytes()
        for idx in (0, 24, 0x10000, 0x10998, len(data)-1):
            changed = data[:idx]+bytes([data[idx] ^ 1])+data[idx+1:]
            with patch.object(Path, 'read_bytes', return_value=changed), self.assertRaises(ValueError):
                io.layout(elf, 'reset')

    @unittest.skipUnless(LOCAL, 'private EL1 capture')
    def test_missing_replaced_or_mistyped_receipts(self):
        rec = json.loads((LEDGER/'verified.json').read_bytes())
        cases = {name: rec['cases'][name] for name in io.CASES}
        summary = rec['summary']
        matrix.check_matrix(cases, summary)
        pairs = {k: (io.unpack((LEDGER/k/'cpu.zlib').read_bytes()), (LEDGER/k/'uart.log').read_bytes())
                 for k in ('request_only', 'reset')}
        self.assertEqual(pilot.compare(cases, pairs), summary)
        for k in io.CASES:
            with self.subTest(missing=k), self.assertRaises(ValueError):
                matrix.check_matrix({name: v for name, v in cases.items() if name != k}, summary)
        for name, field, v in [('payload_02', 'last_edge', 2), ('valid_checked', 'sender_valid_page_observed', False),
                               ('command_barrier', 'last_sender_sample_at_edge', 26), ('inside_hvc_wrapper', 'psci', [RESET]),
                               ('finish_returned', 'finish_w0', None), ('request_only', 'el1_entries', 2),
                               ('reset', 'receiver_validated_page', False), ('busy_tail', 'finish_w0', 1)]:
            bad = cases | {name: cases[name] | {field: v}}
            with self.subTest(case=name, field=field), self.assertRaises(ValueError):
                matrix.check_matrix(bad, summary)
        for field in ('pid', 'parent'):
            v = cases['reset']['pid'] if field == 'pid' else 1
            bad = cases | {'busy_checked': cases['busy_checked'] | {field: v}}
            with self.subTest(field=field), self.assertRaises(ValueError):
                pilot.compare(bad, pairs)
        # Python treats True == 1. The exact serialized receipt must still reject type drift.
        for field, value in [('finish_w0', True), ('el1_entries', 1.0), ('cpu_rows', 1), ('files', cases['reset']['files'])]:
            bad = cases | {'inside_hvc_wrapper': cases['inside_hvc_wrapper'] | {field: value}}
            with (self.subTest(changed=field), patch.object(pilot, 'cohort', return_value=(bad, summary)),
                  self.assertRaises(ValueError)):
                replay.evidence(archive=True)
        with patch.object(replay, 'VERIFIED', '0'*64), self.assertRaises(ValueError):
            replay.evidence(archive=True)
