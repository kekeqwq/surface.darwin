"""Exact QEMU ticket release code against mock PCI arrays; no real ECAM or device access."""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import virt_preflight as trial
import virt_ticket as ticket
from r0 import sha

PROBE = ROOT/'probe'


class TicketRevoke(unittest.TestCase):
    def test_isolated_derivative_keeps_original_fence_and_shutdown(self):
        text = (PROBE/'virt_commit.cpp').read_text()
        marker = '__attribute__((noinline,used)) void denali_commit_event(unsigned kind, unsigned a, unsigned b, unsigned c) {'
        original = ticket.controller(trial.apfs.substitute(text, marker,
            'void cycle_observe(unsigned, unsigned, unsigned, unsigned);\n'+marker+'\n    cycle_observe(kind, a, b, c);'))
        changed = trial.controller_source(original)
        release = '    if (failed) ticketRevoke(stopped);\n'
        self.assertEqual(changed.count(release), 1)
        self.assertEqual(changed.replace(release, '').replace('#include "virt_ticket_revoke.inc"\n', ''), original)
        self.assertLess(changed.index('if (cfg[1] & 4) stopped = 0;'), changed.index(release))
        self.assertLess(changed.index(release), changed.index('denali_commit_event(3,'))
        for bad in (changed, original.replace('ctrl.allow_write', 'true'), original.replace('Locked guard;', '')):
            with self.assertRaises(ValueError):
                trial.controller_source(bad)
        source = trial.supervisor_source()
        self.assertEqual(source.replace('#include "virt_restart_preflight.inc"\n', '').replace(
            '    } else if (equals(line,"restart")) {\n        restart_preflight();\n', ''), trial.fb.source())
        self.assertNotIn(trial.INIT, (trial.fb.INIT, trial.guest.CYCLE_INIT))
        self.assertEqual(trial.INIT[2], trial.guest.INIT)
        with self.assertRaises(ValueError):
            trial.private(ROOT)

    def test_mock_command_and_busy_page(self):
        for name in ('virt_ticket_kernel.inc', 'virt_ticket.h'):
            self.assertEqual(sha(PROBE/name), ticket.PROBES[name])
        # Use the real ticketConsume, ticketCheck and denali_ticket_finish. The omitted
        # region implements the store readback, never invoked in this host-only control.
        code = (PROBE/'virt_ticket_kernel.inc').read_text()
        start = code.index('// Per-page expectations')
        end = code.index('extern "C" int denali_ticket_finish(')
        self.assertLess(start, end)
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            (work/'test_ticket_api.inc').write_text(code[:start]+code[end:])
            exe = work/'control'
            for opt in ('-O0', '-O2'):
                subprocess.run(['c++', '-std=c++17', opt, '-Wall', '-Wextra', '-Werror', '-I', work, '-I', PROBE,
                                PROBE/'test_ticket_revoke.cpp', '-o', exe], check=True, timeout=25)
                subprocess.run([exe], check=True, timeout=15)

    def test_pid1_never_requests_reboot_on_failed_or_changed_receipt(self):
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp)/'preflight'
            for opt in ('-O0', '-O2'):
                subprocess.run(['cc', '-std=c11', opt, '-Wall', '-Wextra', '-Werror', '-I', PROBE,
                                PROBE/'test_restart_preflight.c', '-o', exe], check=True, timeout=25)
                subprocess.run([exe], check=True, timeout=10)

    def test_no_republication_or_bar_access_after_disable(self):
        source = (PROBE/'virt_ticket_revoke.inc').read_text()
        self.assertEqual(source.count('ticketCfg[1] = 0;'), 1)
        pre, post = source.split('ticketCfg[1] = 0;')
        self.assertIn('!ticketCheck(TICKET_BUSY)', pre)
        self.assertIn('!ticketIdentity(2)', pre)
        self.assertNotIn('ticketRam', post)
        self.assertIn('ticketIdentity(0)', post)
        self.assertIn('TICKET_UNCERTAIN', post)
        for word in ('TICKET_VALID', 'ticketRam[', 'ticketNext', 'sp11_nvme_', 'cycle_ready', 'cycle_invoke',
                     'denali_ticket_finish(', 'ticketConsume(', 'map('):
            self.assertNotIn(word, source)
