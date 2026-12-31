"""Host-only ordered cuts. The byte-identical endpoints are NOT a reset witness."""
import json
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import virt_handoff_cut_host as cut
from r0 import sha

REPORT = ROOT/'evidence/darwin-handoff-cut-host.json'
PIN = 'aca1fdfa0782a17fb965e60309beb93ee14661b942dc362b448b058cdc313962'


class HandoffCuts(unittest.TestCase):
    def test_only_derived_host_copy_has_stops_and_loader_is_unmodified(self):
        original = (ROOT/'probe/virt_ticket_kernel.inc').read_text()
        pins, derived = cut.inputs()
        body = derived['virt_ticket_kernel.inc']
        self.assertEqual(re.sub(r'/\*CUT\*/.*?/\*END\*/', '', body, flags=re.DOTALL), original)
        self.assertNotIn('boundary(', body.partition('extern "C" int denali_ticket_finish')[0])
        self.assertIn('ticketRam[i] = ticketWords[i];/*CUT*/ boundary(i+1);', body)
        self.assertEqual(derived['host_efi.inc'], cut.host.fragments()['host_efi.inc'])
        self.assertEqual(derived['host_action.inc'].replace('boundary(31); ', ''), cut.host.fragments()['host_action.inc'])
        with self.assertRaises(ValueError):
            cut.instrument(original.replace('if (ticketCfg[1]) return 0;', ''))
        public = json.loads(REPORT.read_bytes())
        self.assertEqual(sha(REPORT), PIN)
        self.assertEqual(public['baseline_sha256'], cut.PIN)
        self.assertEqual(public['sources'], pins)
        self.assertEqual(public['sp11_sources'], cut.host.SOURCES)
        self.assertEqual(public['generated'], {k: cut.apfs.hash_bytes(v.encode()) for k, v in derived.items()})
        self.assertEqual(public['builds'], [list(b) for b in cut.host.BUILDS])
        self.assertEqual(public['common_flags'], cut.FLAGS)
        for flag in ('hvc_executed', 'guest_executed', 'physical_power_loss', 'torn_store_simulated',
                     'next_firmware_boot', 'next_fence_opened', 'media_takeover', 'writable_cold_resume',
                     'hardware_execution', 'usb_staged', 'install_ready', 'erase_authorized'):
            self.assertIs(public[flag], False)

    def test_cut_before_and_after_publication_have_the_same_receiver_bytes(self):
        doc = json.loads(REPORT.read_bytes())
        cases = doc['cases']
        summary = cut.validate(cases)
        self.assertEqual(summary, doc['summary'])
        self.assertEqual(summary['valid_without_mock_hvc'], 10)
        early = ['command_written', 'command_barrier', 'command_checked', 'state_complete', 'publication_returned']
        self.assertEqual(summary['same_bytes_before_finish_return'], early)
        self.assertEqual(summary['same_bytes_without_mock_hvc'], early+['finish_returned', 'before_mock_hvc'])
        self.assertEqual(sum(row['interrupted'] for row in cases.values()), 33)
        self.assertEqual(sum(row['mock_hvc'] for row in cases.values()), 2)
        self.assertEqual([cases[f'payload_{i:02d}']['generation'] for i in range(1, 20)], [-1]*19)
        self.assertEqual(cases['before_valid']['efi_cleared'], 3)
        for name in ('valid_stored', 'valid_checked', 'uncut_mse_stuck'):
            obs = cases[name]
            self.assertEqual((obs['command'], obs['retained_bar_reads'], obs['efi_retained'], obs['efi_cleared']),
                             (2, 0, 1, 0))
        for name in summary['same_bytes_without_mock_hvc']:
            obs = cases[name]
            self.assertEqual((obs['generation'], obs['command'], obs['efi_retained'], obs['retained_bar_reads']),
                             (1, 0, 0, 1))
            self.assertEqual(obs['mock_hvc'], 0)
        self.assertEqual(cases['uncut_mse_stuck']['finish_return'], 0)
        self.assertEqual(cases['before_mock_hvc']['finish_return'], 1)

    def test_drop_swap_and_alter_every_field(self):
        doc = json.loads(REPORT.read_bytes())
        cases = doc['cases']
        lines = []
        for i in (33, 34, *range(33)):
            name = cut.CASES[i]
            row = cases[name]
            lines.append(' '.join(map(str, [i, *(row[k] for k in cut.FIELDS[1:])]))+'\n')
            with self.subTest(removed=name), self.assertRaises(ValueError):
                cut.validate({k: v for k, v in cases.items() if k != name})
            for key, value in row.items():
                for change in (value ^ 1, bool(value)):
                    with self.subTest(name=name, field=key, change=change), self.assertRaises(ValueError):
                        cut.validate(cases | {name: row | {key: change}})
        raw = ''.join(lines).encode()
        self.assertEqual(cut.decode(raw), cases)
        self.assertEqual(cut.apfs.hash_bytes(raw), doc['stdout_sha256'])
        for altered in (lines[::-1], lines[1:], lines+lines[-1:], lines[:1]+lines[:-1], [' '+lines[0]]+lines[1:]):
            with self.assertRaises(ValueError):
                cut.decode(''.join(altered).encode())

    @unittest.skipUnless(sys.platform == 'darwin' and cut.host.CORE.is_dir(), 'requires pinned SP11 C cores and macOS SDK')
    def test_three_host_builds_reproduce_the_cut_matrix(self):
        self.assertEqual((json.dumps(cut.evidence(), indent=2, sort_keys=True)+'\n').encode(), REPORT.read_bytes())
