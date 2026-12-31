"""Mutations use only the captured traces. No VM, rebuild or guest file is accepted by these tests."""
import contextlib
import io as streams
import json
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import virt_handoff_xnu_evidence as evidence
import virt_handoff_xnu_io as io
import virt_handoff_xnu_trace as audit
import virt_handoff_xnu_verify as verify
from virt_handoff_xnu_io import CASES, COMMANDS, RETURN, WORK, prior

LEDGER = evidence.LEDGER
REPORT = ROOT/'evidence/darwin-handoff-xnu-tcg.json'
PRIVATE = os.geteuid() != 0 and (LEDGER/'cut/run.json').is_file()
PAIRED = PRIVATE and (LEDGER/'verified.json').is_file()


def read(case):
    path = LEDGER/case
    rec = json.loads((path/'run.json').read_bytes())
    return rec, (path/'cpu.log').read_text()


class XnuCut(unittest.TestCase):
    def test_public_pair_is_not_a_completed_reboot(self):
        self.assertEqual(io.sha(REPORT), '2a69a8ffb54decf50a3e145e4011613d8e6f7093202bb0dbe6d65dfa55885f57')
        doc = json.loads(REPORT.read_bytes())
        self.assertEqual(doc['verified_sha256'], evidence.VERIFIED)
        self.assertEqual(doc['capture_sha256'], evidence.RECEIPT)
        self.assertEqual(doc['results']['argv_sha256'], COMMANDS)
        self.assertEqual(doc['results']['observer_sha256'], io.BINARY)
        self.assertEqual(doc['results']['guest_efi'], json.loads(io.REFERENCE.read_bytes())['results']['efi'])
        self.assertEqual(doc['results']['extra_return_pc'], hex(RETURN))
        self.assertEqual(doc['terminal']['plugin_and_pci_sha256'], evidence.PROJECTION)
        self.assertIs(doc['terminal']['raw_cpu_prefix_identical'], False)
        self.assertEqual(doc['terminal']['unequal_bytes_including_registers'], 192)
        self.assertEqual(len(doc['sources']), 33)
        for path, digest in doc['sources'].items():
            self.assertEqual(io.sha(ROOT/path), digest)
        for k in ('xnu_executed', 'pid1_executed', 'no_reboot', 'stop_executed_in_each_guest', 'guest_efi_unchanged'):
            self.assertIs(doc[k], True)
        for k in ('second_firmware_boot', 'guest_reboot_completed', 'next_generation_takeover', 'writable_cold_resume',
                  'physical_power_loss', 'cold_mount_tested', 'hardware_execution', 'usb_staged', 'install_ready',
                  'erase_authorized'):
            self.assertIs(doc[k], False)
        verify.compare(doc['results']['boots'])
        for name, r in doc['results']['boots'].items():
            self.assertEqual(r['qemu_pid'], evidence.PIDS[name])
            self.assertEqual(r['finish_return_w0'], 1)
            self.assertEqual(r['psci_calls'], 5+int(name == 'request'))
            self.assertIs(r['psci_reset_requested'], name == 'request')
        for v in (b'/Users/', b'/nix/', b'/Volumes/', b'put ', b'serial_tx', b'random-seed'):
            self.assertNotIn(v, REPORT.read_bytes())

    @unittest.skipUnless(PAIRED, 'qualified XNU handoff comparison')
    def test_archive_reconstructs_without_writing_or_spawning(self):
        with (contextlib.redirect_stderr(streams.StringIO()), patch.object(io, 'stage', side_effect=AssertionError()),
              patch.object(io, 'store', side_effect=AssertionError()), patch.object(io, 'collect', side_effect=AssertionError()),
              patch.object(io.subprocess, 'Popen', side_effect=AssertionError())):
            self.assertEqual(verify.encoded(evidence.evidence(archive=True))+b'\n', REPORT.read_bytes())
        for k in ('CAPTURE', 'RECEIPT', 'VERIFIED', 'QUALIFY'):
            with self.subTest(key=k), patch.object(evidence, k, '0'*64), self.assertRaises(ValueError):
                evidence.receipts()
        with patch.object(evidence, 'PROJECTION', '0'*64), self.assertRaises(ValueError):
            evidence.terminal()

    def test_fixed_read_only_observer(self):
        self.assertEqual(io.sha(io.SOURCE), io.OBSERVER)
        self.assertEqual(io.sha(io.REFERENCE), io.PIN)
        self.assertEqual((len(io.POINTS), len({p[0] for p in io.POINTS})), (11, 11))
        self.assertEqual(io.POINTS[-1], (0x4eeb73c, 0xd4000002, 'hvc', 0x84000009))
        self.assertEqual(io.POINTS[-3], (0x4eeb7f4, 0x34000080, 'returned', 1))
        self.assertEqual(io.EXIT, {'cut': 86, 'request': 0})
        self.assertEqual(io.POINTS[9][0]+20, io.POINTS[10][0])
        code = io.SOURCE.read_text()
        self.assertIn('if (k == HVC && cut) stop(86);', code)
        self.assertIn('QEMU_PLUGIN_CB_R_REGS', code)
        self.assertNotIn('QEMU_PLUGIN_CB_RW_REGS', code)
        for s in ('write_', 'read_memory', 'set_pc', 'register_vcpu_syscall', 'translate_vaddr'):
            self.assertNotIn('qemu_plugin_'+s, code)
            self.assertFalse(any(name.startswith(s) for name in io.API))
        with (patch.object(io.old, 'reserve', side_effect=ValueError('reserve')),
              patch.object(io.subprocess, 'Popen', side_effect=AssertionError('unexpected child')),
              patch.object(io.tempfile, 'mkdtemp', side_effect=AssertionError('created ledger'))):
            with self.assertRaisesRegex(ValueError, 'reserve'):
                io.collect()
            with self.assertRaisesRegex(ValueError, 'reserve'):
                verify.qualify(LEDGER, replay=False)

    @unittest.skipUnless(PRIVATE, 'private XNU handoff recordings')
    def test_closed_launch_template(self):
        rec, _ = read('cut')
        pair = [io.template(rec, name) for name in CASES]
        self.assertEqual(pair[0][:-1], pair[1][:-1])
        for name, cmd in zip(CASES, pair, strict=True):
            with self.subTest(case=name):
                self.assertEqual(prior.digest(cmd), COMMANDS[name])
                self.assertEqual(cmd[-2:], ['-plugin', f'./handoff.bundle,mode={name}'])
                self.assertEqual(cmd[cmd.index('-monitor')+1], 'none')
                self.assertEqual(cmd[cmd.index('-nic')+1], 'none')
                self.assertEqual(cmd.count('-no-reboot'), 1)
                self.assertEqual(cmd.count('-drive'), 4)
                self.assertEqual(cmd.count(io.fault.DRIVE), 1)
                self.assertEqual(cmd[-1].count(','), 1)
                self.assertEqual(cmd[cmd.index('-dfilter')+1].split(',')[-1], f'{RETURN:#x}+4')
        for name in ('request_only', 'reset', 'cut,mode=request', '', 'fake'):
            with self.subTest(other=name), self.assertRaises(ValueError):
                io.template(rec, name)
        for k in ('-no-reboot', '-dfilter', '-smp', '-drive', 'cpu,nochain', io.fault.DRIVE):
            bad = rec['argv'].copy()
            bad[bad.index(k)] += 'x'
            with self.subTest(replaced=k), self.assertRaises(ValueError):
                io.template(rec | {'argv': bad}, 'cut')

    @unittest.skipUnless(PRIVATE, 'private XNU handoff recordings')
    def test_events_are_not_interchangeable(self):
        rec, cpu = read('cut')
        _, s, _ = rec['inputs']
        self.assertFalse(audit.events(cpu, 'cut', s)['psci_reset_requested'])
        with self.assertRaises(ValueError):
            audit.events(cpu, 'request', s)
        for i, line in enumerate(audit.MARKS):
            self.assertEqual(cpu.count(line), 1)
            for change in ('', line+'\n'+line, line[:-1]+'f', audit.MARKS[(i+1) % len(audit.MARKS)]):
                with self.subTest(point=i, changed=change), self.assertRaises(ValueError):
                    audit.events(cpu.replace(line+'\n', change+'\n', 1), 'cut', s)
        close = audit.gate.ARM+'0x0'
        head, _, end = cpu.rpartition(close+'\n')
        self.assertTrue(head and end)
        for bad in (cpu+audit.RESET+'\n', cpu[:-1], cpu+'pci_nvme_read extra\n', head+end,
                    head+close+'\n'+close+'\n'+end, head+audit.gate.ARM+'0x2\n'+end,
                    head+end.replace(audit.MARKS[6], close+'\n'+audit.MARKS[6]),
                    cpu.replace('arm_psci_call', 'missing', 1), cpu.replace(' PC=', '@handoff-error\n PC=', 1)):
            with self.assertRaises(ValueError):
                audit.events(bad, 'cut', s)

    @unittest.skipUnless(PRIVATE, 'private XNU handoff recordings')
    def test_return_is_direct_not_inferred(self):
        rec, cpu = read('cut')
        _, s, pcs = rec['inputs']
        rows = audit.trace.rows(cpu, s | {audit.RET: RETURN}, pcs)
        split, = [n for n, r in enumerate(rows) if r.key == 'init_receipt' and r.rc == 101]
        end = rows[split:]
        self.assertEqual(audit.continuation(end, s)['finish_return_w0'], 1)
        with self.assertRaises(ValueError):
            audit.continuation(end[:-2]+end[-1:], s)
        for idx, reg in [(-4, 0), (-4, 30), (-3, 1), (-3, 3), (-3, 30), (-2, 0), (-2, 19), (-2, 29),
                         (-2, 30), (-1, 0), (-1, 1), (-1, 19), (-1, 30)]:
            bad = end.copy()
            regs = list(end[idx].regs)
            regs[reg] ^= 1
            bad[idx] = bad[idx]._replace(regs=tuple(regs))
            with self.subTest(row=idx, reg=reg), self.assertRaises(ValueError):
                audit.continuation(bad, s)
        for idx in range(-4, 0):
            bad = end.copy()
            bad[idx] = bad[idx]._replace(sp=end[idx].sp+16)
            with self.subTest(row=idx, field='sp'), self.assertRaises(ValueError):
                audit.continuation(bad, s)

    @unittest.skipUnless(PRIVATE, 'private XNU handoff recordings')
    def test_old_guest_cannot_replace_new_events(self):
        old = WORK/'ledger-preflight-s5socad7/clean'
        rec = json.loads((old/'run.json').read_bytes())
        _, s, pcs = rec['inputs']
        cpu = (old/'cpu.log').read_text()
        rows = audit.trace.rows(cpu, s, pcs)
        self.assertEqual(rows[-1].key, '_cycle_hvc')
        self.assertNotIn(audit.RET, [r.key for r in rows])
        for case in CASES:
            with self.assertRaises(ValueError):
                audit.events(cpu, case, s)
        with self.assertRaises(ValueError):
            audit.continuation(rows, s)

    @unittest.skipUnless(PAIRED, 'qualified XNU handoff comparison')
    def test_only_control_reaches_psci(self):
        rec, cpu = read('request')
        _, s, _ = rec['inputs']
        self.assertTrue(audit.events(cpu, 'request', s)['psci_reset_requested'])
        self.assertTrue(cpu.endswith(audit.MARKS[-1]+'\n'+audit.RESET+'\n'))
        for bad in (cpu.removesuffix(audit.RESET+'\n'), cpu+audit.RESET+'\n', cpu.replace(audit.RESET, 'missing'),
                    cpu.replace(audit.RESET, audit.RESET.replace('84000009', '84000008')),
                    cpu.replace(audit.MARKS[-1]+'\n'+audit.RESET, audit.RESET+'\n'+audit.MARKS[-1])):
            with self.assertRaises(ValueError):
                audit.events(bad, 'request', s)
        with self.assertRaises(ValueError):
            audit.events(cpu, 'cut', s)

    @unittest.skipUnless(PAIRED, 'qualified XNU handoff comparison')
    def test_pair_and_individual_fields(self):
        pair = json.loads((LEDGER/'verified.json').read_bytes())['boots']
        verify.compare(pair)
        for case in CASES:
            for field in sorted(set(pair[case])-verify.VARIABLE):
                bad = pair | {case: pair[case] | {field: None}}
                with self.subTest(case=case, missing=field), self.assertRaises(ValueError):
                    verify.compare(bad)
            other = pair['cut' if case == 'request' else 'request']
            for field in ('logs', 'execution', 'psci_reset_requested', 'psci_calls', 'output', 'qemu_pid'):
                bad = pair | {case: pair[case] | {field: other[field]}}
                with self.subTest(case=case, swapped=field), self.assertRaises(ValueError):
                    verify.compare(bad)
            for field, v in [('finish_return_w0', True), ('valid_word_readback', 1), ('command_readback', False),
                             ('cpu_rows', 2375), ('entry_sp_mod16', [0, 0, 4])]:
                with self.subTest(case=case, changed=field), self.assertRaises(ValueError):
                    verify.compare(pair | {case: pair[case] | {field: v}})

    @unittest.skipUnless(PRIVATE, 'private XNU handoff recordings')
    def test_cut_independent_storage_and_power(self):
        with (contextlib.redirect_stderr(streams.StringIO()), patch.object(io, 'stage', side_effect=AssertionError()),
              patch.object(io, 'dialogue', side_effect=AssertionError()),
              patch.object(io.subprocess, 'Popen', side_effect=AssertionError())):
            _, row = verify.arm(LEDGER/'cut', 'cut', None)
        self.assertEqual(row['execution']['qemu_exit'], 86)
        self.assertEqual(row['psci_calls'], 5)
        self.assertIs(row['psci_reset_requested'], False)
        self.assertEqual(row['ticket_events'], [[1, 0, 1, 292], [2, 0, 8194, 556], [3, 0, 1, 1]])
        self.assertEqual([row[k] for k in ('commands', 'driver_returns', 'completed_writes_ok', 'flushes_ok',
                         'final_readback', 'syscall', 'syscall_reboot', 'job_exit_after_stop', 'finish_return_w0')],
                         [593, 592, 34, 3, 259, 159, 55, 23, 1])
        for k in ('controller_stopped', 'bus_master_disabled', 'global_shutdown', 'successor_published',
                  'ticket_mse_cleared_at_dispatch', 'valid_word_readback', 'hvc_instruction_callback'):
            self.assertIs(row[k], True)
