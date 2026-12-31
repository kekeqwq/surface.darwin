"""Cold replay and negative cases. Never start QEMU or mutate the stored captures."""
import copy
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import virt_handoff_cold_evidence as evidence
import virt_handoff_cold_trace as trace
from virt_handoff_cold_evidence import CASES, ROLES, capture, ctrl, encoded, sha

PIN = 'df123043167bf6b549b1e5796b5774711d1aa03d05a2c74617ca16ebe38b1ad7'
PRIVATE = os.geteuid() != 0 and all((evidence.location(case)/'capture.json').is_file() for case in CASES)


def flip(rows, i, reg):
    changed = rows.copy()
    regs = list(rows[i].regs)
    regs[reg] ^= 1
    changed[i] = rows[i]._replace(regs=tuple(regs))
    return changed


class Public(unittest.TestCase):
    def test_report_and_limits(self):
        raw = evidence.REPORT.read_bytes()
        self.assertEqual(sha(evidence.REPORT), PIN)
        doc = json.loads(raw)
        self.assertEqual(encoded(doc), raw)
        evidence.compare(doc['cases'])
        for path, pin in doc['sources'].items():
            self.assertEqual(sha(ROOT/path), pin, path)
        self.assertEqual(doc['source_references'], [sha(ctrl.REFERENCE), sha(capture.paired.REPORT),
                                                    sha(capture.ro.reader.READER_REF)])
        for k in ('readonly_backing', 'cold_mount_tested', 'fresh_volatile_ticket_device_on_refusal'):
            self.assertIs(doc[k], True)
        for k in ('retained_ticket_tested', 'writable_cold_resume', 'rollback_protection_tested',
                  'firmware_variable_persistence_tested', 'physical_power_loss', 'hardware_execution',
                  'install_ready', 'erase_authorized', 'usb_staged'):
            self.assertIs(doc[k], False)
        for text in (b'put ', b'serial_tx', b'/Users/', b'/nix/', b'ledger-', b'random-seed', b'boot.id'):
            self.assertNotIn(text, raw)

    def test_each_pair_has_two_claims_for_the_same_medium(self):
        doc = json.loads(evidence.REPORT.read_bytes())
        prior = json.loads(ctrl.REFERENCE.read_bytes())['results']['boots']
        chain = json.loads(capture.paired.REPORT.read_bytes())['control']
        for case in CASES:
            entry = doc['cases'][case]
            row = chain if case == 'open' else prior[case]
            self.assertEqual(entry['source']['source_cpu'], row['logs']['cpu.log'])
            self.assertEqual(entry['source']['compressed_sha256'], row['logs']['snapshot.zlib'])
            a, b = entry['refuse'], entry['reader']
            self.assertNotEqual(a['claim_sha256'], b['claim_sha256'])
            self.assertEqual(a['output'], b['output'])
            self.assertEqual(a['store_events'], [[1, 1, 15, 292], [2, 0, 0, 0], [3, 0, 0, 1]])
            self.assertEqual((a['driver_returns'], a['last_read_cid'], a['syscalls']), (291, 296, 120))
            self.assertEqual((a['sysctl_error'], a['copy_bytes'], a['public_status']), (0, 4, 0))
            self.assertEqual(b['store_events'], [[1, 2, 0, 292], [2, 6, 0, 0], [3, 0, 0, 1]])
            self.assertEqual((b['overlay_pages'], b['selected_xid'], b['best_at']), (31, 6, 3))
            self.assertNotEqual(a['efi'], b['efi'])

    def test_no_role_swaps_or_upgrade_from_readability(self):
        cases = json.loads(evidence.REPORT.read_bytes())['cases']
        for role, field, bad in [('refuse', 'fence_called', True), ('refuse', 'ticket_consumed', True),
                                 ('refuse', 'claim_sha256', cases['cut']['reader']['claim_sha256']),
                                 ('refuse', 'restart_allowed', True), ('refuse', 'status', 0),
                                 ('reader', 'eof', False), ('reader', 'bytes_verified', 4095),
                                 ('reader', 'writes', 1), ('reader', 'read_only', False),
                                 ('reader', 'output', cases['open']['reader']['output']),
                                 ('reader', 'qemu_pid', cases['request']['reader']['qemu_pid'])]:
            wrong = copy.deepcopy(cases)
            wrong['cut'][role][field] = bad
            with self.subTest(role=role, field=field), self.assertRaises(ValueError):
                evidence.compare(wrong)
        with self.assertRaises(ValueError):
            evidence.compare(cases | {'cut': cases['request']})

    def test_no_user_selected_ledger_or_disk(self):
        with self.assertRaises(ValueError):
            evidence.location('../open')
        with self.assertRaises(ValueError):
            capture.source('/dev/disk0')
        self.assertEqual(capture.TX, {'refuse': ['df', 'restart', 'df', 'job'],
                                      'reader': ['df', 'get', 'df', 'job', 'ticks']})


@unittest.skipUnless(PRIVATE, 'private cold handoff archive')
class Archive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        d = evidence.location('cut')/'refuse'
        cls.raw = (d/'cpu.log').read_text()
        _, cls.s, cls.pcs = json.loads((d/'run.json').read_bytes())['inputs']
        cls.rows = ctrl.trace.rows(cls.raw, cls.s, cls.pcs)
        cls.names = [r.key for r in cls.rows]

    def test_no_launch_or_staging_on_archive_replay(self):
        with (patch.object(subprocess, 'Popen', side_effect=AssertionError()),
              patch.object(capture, 'stage', side_effect=AssertionError()),
              patch.object(ctrl.c2, 'DataMedium', side_effect=AssertionError()),
              patch.object(Path, 'write_bytes', side_effect=AssertionError())):
            self.assertEqual(encoded(evidence.evidence()), evidence.REPORT.read_bytes())
        with patch.dict(evidence.CAPTURES, {'cut': (evidence.CAPTURES['cut'][0], '0'*64)}), self.assertRaises(ValueError):
            evidence.records('cut')

    def test_no_writable_transport_or_claim_substitution(self):
        for role in ROLES:
            rec = json.loads((evidence.location('cut')/role/'run.json').read_bytes())
            capture.validate(rec, role, rec['source'])
            for action in ('writable', 'claim', 'dialogue', 'reboot'):
                wrong = copy.deepcopy(rec)
                if action == 'writable':
                    cmd = wrong['argv']
                    cmd[cmd.index(capture.ro.SLOT)] = capture.ro.store.DRIVE
                elif action == 'claim':
                    wrong['inputs'][0]['store_claim'] = '0'*64
                elif action == 'dialogue':
                    wrong['serial_tx'].append('restart')
                else:
                    wrong['argv'].remove('-no-reboot')
                with self.subTest(role=role, action=action), self.assertRaises(ValueError):
                    capture.validate(wrong, role, rec['source'])

    def test_only_one_exact_adjacent_non_io_duplicate(self):
        raw = (evidence.location('request')/'refuse/cpu.log').read_text()
        normalized, duplicates = trace.stream(raw, self.s, 'request', 'refuse')
        self.assertEqual(duplicates, 1)
        self.assertEqual(raw.count(' PC=')-normalized.count(' PC='), 1)
        parts = raw.split(' PC=')
        self.assertEqual(parts[1170], parts[1171])
        for replacement in (parts[1171].replace('X25=000000000000005a', 'X25=000000000000005b'),
                            parts[1171]+'pci_cfg_write\n', parts[1171]+' PC='+parts[1171]):
            with self.assertRaises(ValueError):
                trace.stream(' PC='.join(parts[:1171]+[replacement]+parts[1172:]), self.s, 'request', 'refuse')
        with self.assertRaises(ValueError):
            trace.stream(raw, self.s, 'cut', 'refuse')

    def test_storage_refusal_needs_all_reads_and_stop(self):
        begin = self.names.index(ctrl.commit.EVENT)
        for i, reg in ((begin-2, 1), (begin-1, 0), (begin, 2), (begin, 3), (begin+1, 2), (begin+2, 2),
                       (begin+3, 30), (begin+4, 3), (begin+7, 3), (begin+9, 2)):
            with self.subTest(row=i, reg=reg), self.assertRaises(ValueError):
                trace.controller(self.raw, flip(self.rows, i, reg), self.s)
        for key in (ctrl.commit.FENCE, ctrl.ticket.IN, ctrl.ticket.FINISH, '_reboot', '_mount'):
            altered = self.rows.copy()
            altered[-1] = altered[-1]._replace(key=key)
            with self.subTest(key=key), self.assertRaises(ValueError):
                trace.controller(self.raw, altered, self.s)

    def test_cid_cannot_cross_cpu_boundaries(self):
        parts = self.raw.split(' PC=')
        i = self.names.index(ctrl.commit.EVENT)-1
        completion = trace.bus.transactions(ctrl.commit.prefix_ops())[-1][-1]+'\n'
        self.assertIn(completion, parts[i])
        parts[i] = parts[i].replace(completion, '')
        parts[i+1] += completion
        moved = ' PC='.join(parts)
        self.assertEqual(trace.bus.pci(self.raw), trace.bus.pci(moved))
        with self.assertRaises(ValueError):
            trace.controller(moved, self.rows, self.s)

    def test_unknown_status_is_not_success_and_refusal_needs_a_live_console(self):
        query = self.names.index(ctrl.audit.QUERY)
        after = self.names.index('_statfs64', query+14)
        for i, reg in ((query, 0), (query+1, 5), (query+3, 0), (query+3, 1), (query+5, 0),
                       (query+6, 2), (query+13, 1), (after, 0), (after+1, 0)):
            with self.subTest(row=i, reg=reg), self.assertRaises(ValueError):
                trace.decision(flip(self.rows, i, reg), self.s)
        with self.assertRaises(ValueError):
            trace.decision(self.rows[:self.names.index('_fork', after)], self.s)

    def test_reader_cannot_use_another_medium_or_challenge(self):
        d = evidence.location('cut')/'reader'
        rec = json.loads((d/'run.json').read_bytes())
        _, snap, token = capture.source('cut')
        _, _, other = capture.source('open')
        self.assertNotEqual(token, other)
        with self.assertRaises(ValueError):
            trace.reader(d, rec, snap, other)
        with self.assertRaises(ValueError):
            capture.validate(rec, 'reader', capture.source('request')[0])
