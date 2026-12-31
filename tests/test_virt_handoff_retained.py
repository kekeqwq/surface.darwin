"""A candidate digest is not evidence of a reset or permission for a cold writer."""
import json
import os
import struct
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import virt_handoff_retained_host as replay
from virt_handoff_retained_host import (
    CASES,
    FIELDS,
    ROLES,
    cold,
    ctrl,
    hash_bytes,
    inputs,
    sha,
)

PIN = '1c2d3d4e35cf820df216fe10d2ea2099680af83348da8e3c271cde37ab401b63'
PRIVATE = (sys.platform == 'darwin' and os.geteuid() != 0 and inputs.host.CORE.is_dir() and
           inputs.chain.CONTROL.is_dir() and inputs.cut.LEDGER.is_dir() and inputs.ro.ROOT.is_dir() and
           all(cold.location(c).is_dir() for c in CASES))


class Retained(unittest.TestCase):
    def setUp(self):
        self.doc = json.loads(replay.REPORT.read_bytes())
        self.cases = self.doc['cases']

    def test_sources_and_limits(self):
        raw = replay.REPORT.read_bytes()
        self.assertEqual(sha(replay.REPORT), PIN)
        self.assertEqual(cold.encoded(self.doc), raw)
        self.assertEqual(self.doc['sources'], replay.sources())
        for path, pin in self.doc['sources'].items():
            self.assertEqual(sha(ROOT/path), pin, path)
        self.assertEqual(self.doc['references'], {'xnu': sha(ctrl.REFERENCE), 'chain': sha(cold.capture.paired.REPORT),
                                                  'cold': sha(cold.REPORT), 'host': sha(inputs.HOST)})
        self.assertEqual(self.doc['sp11_sources'], replay.CORE)
        self.assertEqual(self.doc['builds'], [list(v) for v in inputs.host.BUILDS])
        self.assertEqual(self.doc['reader_excluded_symbols'], sorted(replay.MUTATORS))
        for key in ('guest_executed', 'apfs_mounted', 'captured_ticket_ram', 'real_reset_observed_in_mock',
                    'physical_power_loss', 'retained_page_guest_boot', 'test_ram_persistence_proven', 'rollback_protection',
                    'firmware_variable_persistence', 'writable_cold_resume', 'hardware_execution', 'usb_staged',
                    'install_ready', 'erase_authorized'):
            self.assertIs(self.doc[key], False, key)
        for word in (b'ledger-', b'build/', b'/Users/', b'put ', b'serial_tx', b'boot.id', b'random-seed'):
            self.assertNotIn(word, raw)

    def test_published_words_and_distinct_histories(self):
        prior = inputs.references()['cases']
        for case in CASES:
            row = self.doc['inputs'][case]
            original = prior[case]['source']
            self.assertEqual(row['cpu_sha256'], original['source_cpu'])
            self.assertEqual(row['medium_sha256'], original['medium_sha256'])
            self.assertEqual(row['out_sha256'], original['window_sha256'])
            self.assertEqual(row['compressed_sha256'], original['compressed_sha256'])
            self.assertIs(row['previously_consumed'], case == 'open')
            self.assertIs(row['last_boot_stopped_controller'], case != 'open')
            self.assertIs(row['publisher_reset_requested'], case != 'cut')
            digest = bytes.fromhex(row['out_sha256'])
            page = inputs.published_page(struct.unpack('<4Q', digest))
            self.assertEqual(hash_bytes(page), row['reconstructed_page_sha256'])
            self.assertEqual(struct.unpack_from('<II', page), (0x44574d31, 1))
            self.assertEqual(page[8:40], digest)
            self.assertEqual(page[40:80], bytes(255-b for b in page[:40]))
            self.assertEqual(page[80:], bytes(4096-80))
        for bad in [(0,)*4, (1, 2, 3), (1, 2, 3, -1), (1, 2, 3, 1 << 64), (True, 2, 3, 4)]:
            with self.assertRaises(ValueError):
                inputs.published_page(bad)

    def test_only_the_warm_mock_arms_and_neither_sends_writes(self):
        self.assertEqual(replay.validate(self.cases), self.doc['summary'])
        self.assertEqual(self.doc['summary'], {'observations_per_build': 37, 'warm_mock_fences': 3,
                                               'reader_mock_fences': 0, 'read_only_preloads_completed': 3})
        for case in CASES:
            pair = self.cases[case]['Published']
            for role in ROLES:
                row = pair[role]
                self.assertEqual((row['generation'], row['efi'], row['inspect'], row['qualification_reads']),
                                 (1, 0, 0, 292))
                self.assertEqual((row['writes'], row['flushes']), (0, 0))
                self.assertEqual((row['mode'], row['consumed'], row['fence_calls'], row['allow_write'], row['reads']),
                                 (2, 1, 1, 1, 292) if role == 'warm' else (1, 0, 0, 0, 304))
        for fault in ('Busy', 'BusyMse'):
            for row in self.cases['open'][fault].values():
                self.assertEqual((row['generation'], row['inspect'], row['submitted']), (-1, -1, 0))
                self.assertEqual((row['bar_reads'], row['efi']), (1, 3) if fault == 'Busy' else (0, 1))

    def test_distinguish_refusal_layers_and_late_faults(self):
        cases = self.cases['cut']
        self.assertEqual(cases['Empty']['warm']['inspect'], 15)
        for fault in ('Empty', 'BadTail', 'Torn', 'PastLimit', 'Blank', 'WrongLine', 'Seeded'):
            reader = cases[fault]['reader']
            self.assertEqual((reader['efi'], reader['inspect'], reader['submitted']), (3, -1, 0))
        for fault in ('OtherSlot', 'BothSlots'):
            reader = cases[fault]['reader']
            self.assertEqual((reader['efi'], reader['inspect'], reader['submitted']), (0, -1, 0))
        for fault, status, reads in [('BadBackup', 9, 2), ('WindowTail', 15, 292), ('LastEio', 11, 291)]:
            for r in cases[fault].values():
                self.assertEqual((r['inspect'], r['reads'], r['mode'], r['consumed']), (status, reads, 0, 0))
        for fault in ('LateTail', 'LateEio'):
            r = cases[fault]['reader']
            self.assertEqual((r['submitted'], r['errors'], r['preloaded_pages']), (302, int(fault == 'LateEio'), 22))
            self.assertEqual((r['mode'], r['mode_before_exit_or_stop'], r['failed'], r['stopped']), (1, 0, 1, 1))
        self.assertEqual(self.doc['preload_ranges'][-1], [178, 11])

    def test_no_writer_in_the_retained_controller(self):
        reader = inputs.ro.reader.controller((inputs.PROBE/'virt_commit.cpp').read_text())
        generated = inputs.reader_controller(reader)
        self.assertEqual(hash_bytes(generated.encode()), self.doc['retained_controller_sha256'])
        self.assertIn('chosen->getProperty("denali-retained-sha256")', generated)
        self.assertIn('!chosen->getProperty("denali-store-sha256")', generated)
        self.assertIn('qualified && !failed ? 1 : 0', generated)
        self.assertIn('!retainedRead(unsigned(block), n, dst)', generated)
        self.assertNotIn('ticketConsume', generated)
        for name in replay.MUTATORS:
            self.assertNotIn(name[1:]+'(', generated)
        with self.assertRaises(ValueError):
            inputs.reader_controller(reader.replace('? 1 : 0', '? 2 : 0'))
        with self.assertRaises(ValueError):
            inputs.reader_controller((inputs.PROBE/'virt_commit.cpp').read_text())

    def test_all_observations_are_required_and_typed(self):
        lines = []
        for case, fault, role in replay.plan():
            arm = self.cases[case][fault]
            row = arm.pop(role)
            with self.assertRaises(ValueError):
                replay.validate(self.cases)
            arm[role] = row
            values = [CASES.index(case), replay.FAULTS.index(fault), ROLES.index(role), *(row[k] for k in FIELDS)]
            lines.append(' '.join(map(str, values))+'\n')
            for key, old in row.items():
                for bad in (old ^ 1, bool(old)):
                    with (self.subTest(case=case, fault=fault, role=role, key=key, value=bad),
                          patch.dict(row, {key: bad}), self.assertRaises(ValueError)):
                        replay.validate(self.cases)
        raw = ''.join(lines).encode()
        self.assertEqual(hash_bytes(raw), self.doc['stdout_sha256'])
        self.assertEqual(replay.decode(raw), self.cases)
        for change in (raw[:-1], b' '+raw, raw+raw, ''.join(lines[1:]).encode(), ''.join(lines[::-1]).encode()):
            with self.assertRaises(ValueError):
                replay.decode(change)


@unittest.skipUnless(PRIVATE, 'requires the fixed private source snapshots, pinned SP11 core and macOS SDK')
class Archive(unittest.TestCase):
    def test_no_swapped_or_missing_publisher_or_consumption(self):
        prior = inputs.references()['cases']
        d = inputs.chain.CONTROL
        _, symbols, _ = json.loads((d/'run.json').read_bytes())['inputs']
        cpu = (d/'cpu.log').read_text()
        source = prior['open']['source']
        page = inputs.publication('open', cpu, symbols, source)
        self.assertEqual(hash_bytes(page), json.loads(replay.REPORT.read_bytes())['inputs']['open']['reconstructed_page_sha256'])
        with self.assertRaises(ValueError):
            inputs.publication('cut', cpu, symbols, prior['cut']['source'])
        with self.assertRaises(ValueError):
            inputs.publication('open', cpu, symbols, source | {'window_sha256': prior['cut']['source']['window_sha256']})
        for name in (ctrl.ticket.OUT, ctrl.ticket.FINISH, ctrl.ticket.EVENT, ctrl.ticket.IN):
            pc = f' PC={symbols[name]:016x} '
            head, _, tail = cpu.rpartition(pc)
            changed = head+' PC=0000000000000000 '+tail
            with self.subTest(name=name), self.assertRaises(ValueError):
                inputs.publication('open', changed, symbols, source | {'source_cpu': hash_bytes(changed.encode())})

    def test_three_host_builds_reproduce_the_report_without_a_guest(self):
        popen = subprocess.Popen
        runs = []

        def host_only(cmd, *args, **kwargs):
            name = Path(cmd[0]).name
            if name in ROLES:
                self.assertEqual(cmd, [kwargs['cwd']/name])
                runs.append(name)
            else:
                self.assertIn(name, ('cc', 'c++', 'xcrun'))
                if name == 'xcrun':
                    self.assertIn(cmd[1], ('--sdk', 'nm', 'clang', 'clang++'))
            return popen(cmd, *args, **kwargs)

        with (patch.object(subprocess, 'Popen', side_effect=host_only),
              patch.object(ctrl.c2, 'DataMedium', side_effect=AssertionError()),
              patch.object(cold.capture, 'stage', side_effect=AssertionError()),
              patch.object(ctrl, 'stage', side_effect=AssertionError())):
            self.assertEqual(cold.encoded(replay.evidence()), replay.REPORT.read_bytes())
        self.assertEqual(runs, [role for _, _, role in replay.plan()]*3)
