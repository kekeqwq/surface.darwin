"""Restart gate invariants, including false-success controls. No QEMU or private media needed."""
import copy
import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import virt_reset_evidence as evidence
import virt_reset_io as io
import virt_reset_layout as layout
import virt_reset_power as power
import virt_reset_verify as verify
from r0 import sha
from virt_detach_trace import Row


def record(key, x0=1, lr=io.BASE+layout.CALLBACK_LR, x8=0, sp=0x8000):
    regs = [0]*31
    regs[0], regs[8], regs[29], regs[30] = x0, x8, sp, lr
    return Row(key, tuple(regs), sp, 0x204)


def branch(case, s):
    rows = [record('init_receipt', 101), record('_unix_syscall'), record('_reboot', lr=s['syscall.ret']),
            record('_PEHaltRestart', lr=s['halt.spin'], sp=0x8100),
            record('_PEHaltRestartInternal', lr=s['halt.spin'], sp=0x8100),
            record('_cycle_action'), record('gate.type'), record('gate.ram')]
    if case == 'clean':
        return rows+[record('gate.ready'), record('gate.allow', x8=1), record('_sp11_power_dispatch'),
                     record('_cycle_invoke', power.power.RESET),
                     record('_denali_ticket_finish', lr=io.BASE+io.INVOKE+0x40, sp=0x7f00),
                     record('_denali_ticket_event', lr=io.BASE+layout.EVENT_LR, sp=0x7e00),
                     record('_cycle_hvc', lr=io.BASE+io.INVOKE+0x50, sp=0x7f00)]
    if case == 'late':
        rows.extend([record('gate.ready'), record('gate.other')])
    return rows+[record('gate.deny', x8=8 if case == 'eio' else 0), record('halt.spin', 0xffffffff, sp=0x8100)]


class RestartGate(unittest.TestCase):
    def test_gate_arguments_and_frame(self):
        s = {'halt.spin': io.BASE+io.HALT+0x38, 'syscall.ret': io.BASE+io.base.SYSCALL}
        for case in io.CASES:
            rows = branch(case, s)
            result = power.gate(rows, s, case)
            self.assertIs(result['returned_to_halt_loop'], case != 'clean')
            self.assertEqual(result['ready_at_gate'], {'eio': None, 'late': 0, 'clean': 1}[case])
            for i, r in enumerate(rows[3:], 3):
                for new in ([], [r, r], [r._replace(psr=0x3c4)]):
                    with self.subTest(case=case, row=i), self.assertRaises(ValueError):
                        power.gate(rows[:i]+new+rows[i+1:], s, case)
                if r.key.startswith('gate.') or r.key == '_cycle_action':
                    errors = [r._replace(sp=0x9000), r._replace(regs=r.regs[:30]+(0,))]
                    if r.key != 'gate.type' and r.key != '_cycle_action':
                        errors.append(r._replace(regs=r.regs[:8]+(7,)+r.regs[9:]))
                    for bad in errors:
                        with self.subTest(case=case, stage=r.key), self.assertRaises(ValueError):
                            power.gate(rows[:i]+[bad]+rows[i+1:], s, case)
            for other in io.CASES:
                if other != case:
                    with self.assertRaises(ValueError):
                        power.gate(rows, s, other)
            if case != 'clean':
                for last in (record('halt.spin', 0, sp=0x8100), record('halt.spin', 0xffffffff, sp=0x8200)):
                    with self.assertRaises(ValueError):
                        power.gate(rows[:-1]+[last], s, case)

    def test_halt_before_host_stop_not_a_timeout(self):
        pc = io.BASE+io.HALT+0x38
        block = f' PC={pc:016x} X00=00000000ffffffff X01=0000000000000000\nPSTATE=0000000000000204 ---- EL1t \n'
        terminal = 'arm_psci_call PSCI Call x0=0x0000000084000009 x1=0x0000000000000000 x2=0x0000000000000000 ' \
                   'x3=0x0000000000000000 cpuid=0x0\n'
        for case in ('eio', 'late'):
            self.assertEqual(power.spin_records(block*4, pc, case), 4)
            for text in ('', block, block*2, block*3+terminal, block*3+'qemu_system_shutdown_request reason=6\n',
                         block*2+block.replace('ffffffff', '00000000'), block.replace('EL1t', 'EL0t')*3):
                with self.subTest(case=case), self.assertRaises(ValueError):
                    power.spin_records(text, pc, case)
        self.assertEqual(power.spin_records(terminal, pc, 'clean'), 0)
        for bad in (block+terminal, terminal.replace('84000009', '84000008'), terminal+'extra\n'):
            with self.assertRaises(ValueError):
                power.spin_records(bad, pc, 'clean')

    def test_fields_use_data_not_text_relocation(self):
        blob = bytes.fromhex('5f2403d51f04007108010054885300f0084947f9a80000b5285500b008e10b91'
                             '080140f9680000b400008012c0035fd6285700b0081d48b91f05007180000054')
        image = bytes(io.ACTION & 4095)+blob
        bases = [0x595ee90, 0x59902f8, 0x59d081c]
        for (off, width), want in zip(layout.FIELDS.values(), bases, strict=True):
            pc = (io.ACTION & 4095)+off
            self.assertEqual(layout.load_x8(image, pc, width)+(io.ACTION & ~4095), want)
            for pos in (pc, pc+4, *([pc+8] if off == 24 else [])):
                changed = bytearray(image)
                changed[pos] ^= 1
                with self.assertRaises(ValueError):
                    layout.load_x8(changed, pc, width)
            with self.assertRaises(ValueError):
                layout.load_x8(image, pc, 12-width)
        with self.assertRaises(ValueError):
            io.recipe(ROOT, 'latest', '0'*16)
        with self.assertRaises(ValueError):
            io.bind(ROOT, {}, 'clean', object())

    def test_published_triple(self):
        doc = json.loads((ROOT/'evidence/darwin-restart-gate-tcg.json').read_bytes())
        result = doc['results']
        raw = (json.dumps(result, sort_keys=True, indent=2)+'\n').encode()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), evidence.PIN)
        self.assertEqual(doc['verified_sha256'], evidence.PIN)
        self.assertEqual(doc['capture_sha256'], evidence.CAPTURE)
        self.assertEqual(doc['cli_replay_log_sha256'], evidence.LOG)
        self.assertEqual(doc['rules'], io.CONFIG)
        self.assertEqual(result['layout']['gate_sites'], io.POINTS)
        self.assertEqual(result['layout']['data_delta'], 0x4b90000)
        self.assertEqual(result['efi'], io.last.base.reference()['efi'])
        self.assertEqual(result['last_read_reference'], sha(io.REFERENCE))
        self.assertEqual(result['detach_reference'], io.last.base.REF_PIN)
        for name, pin in doc['sources'].items():
            self.assertEqual(sha(ROOT/name), pin)
        self.assertIs(doc['no_reboot'], True)
        for name in ('feedback_profile', 'failed_guest_published_successor', 'failed_guest_issued_reset',
                     'power_loss_test', 'torn_write', 'flush_failure_injected', 'reboot_completed',
                     'second_firmware_boot', 'hardware_execution', 'usb_staged', 'install_ready', 'erase_authorized'):
            self.assertIs(doc[name], False)
        boots = result['boots']
        verify.compare(boots)
        for case in io.CASES:
            good = case == 'clean'
            item = boots[case]
            self.assertEqual(item['vfs_returns']['_unmount'], 0)
            self.assertEqual(item['ram_failures_at_gate'], 8 if case == 'eio' else 0)
            self.assertEqual(item['psci_calls'], 5+good)
            self.assertIs(item['psci_reset_requested'], good)
            self.assertIs(item['successor_published'], good)
            self.assertEqual(item['execution']['host_signal'], None if good else 'SIGTERM')
            self.assertEqual(item['pe_return_signed_w0'], None if good else -1)
            for key, val in {'psci_reset_requested': not good, 'successor_published': not good, 'psci_calls': 7,
                             'ticket_finish_called': not good, 'ticket_mse_cleared_at_dispatch': not good,
                             'ticket_events': [], 'ticket_before_request': [], 'store_events': [], 'callback_path': [],
                             'ram_failures_at_gate': 1, 'ready_at_gate': 2, 'pe_return_signed_w0': 0, 'scratch_forced': True,
                             'global_forced_mounts': 3, 'how': 8, 'syscall_reboot': 159, 'normal_sync': False,
                             'raw_spin_entries': 2, 'guest_reboot_completed': True, 'second_firmware_boot': True,
                             'controller_stopped': False, 'bus_master_disabled': False, 'cid322_status': 3,
                             'cid597_status': 5, 'failed_driver_w0_signed': 0, 'output': item['input']}.items():
                bad = copy.deepcopy(boots)
                bad[case][key] = val
                with self.subTest(case=case, field=key), self.assertRaises(ValueError):
                    verify.compare(bad)
