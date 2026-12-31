"""Diskless checks. No QEMU, firmware, platform SDK, media or raw guest required."""
import copy
import json
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import c2
import virt_darwin as guest
import virt_darwin_trace as trace

SAMPLE = json.loads((ROOT/'evidence/darwin-console-tcg.json').read_text())


class DarwinGuest(unittest.TestCase):
    def test_console_requires_challenge_response_and_a_live_timer(self):
        version = next(s for s in SAMPLE['dual_console'] if s.startswith('Darwin Kernel Version'))
        log = version+'\n\n'+'\n'.join(SAMPLE['dual_console'])
        challenge = SAMPLE['cases']['dual']['challenge']
        self.assertEqual(trace.dialogue(log, challenge, 2, True), [2, 12])
        for bad in (log[:-1], log+trace.PROMPT, log.replace('completed sleeps: 12', 'completed sleeps: 2'),
                    log.replace('\n'+challenge+'\n', '\n'), log.replace('fsynced', 'not fsynced', 1),
                    log.replace('uid=0', 'uid=1'), log.replace('disk1s1  rw', 'disk1s1  ro'),
                    log.replace('exited 23', 'exited 0'), log.replace('CPUs: 2', 'CPUs: 1'), 'panic(cpu 0)'+log):
            with self.subTest(tail=bad[-60:]), self.assertRaises(ValueError):
                trace.dialogue(bad, challenge, 2, True)
        with self.assertRaises(ValueError):
            trace.dialogue(log, challenge, 2, False)
        for text in ('', 'test', 'aabbccdd\n', '../guest', '0011223344', 'aabbccDD'):
            with self.subTest(text=text), self.assertRaises(ValueError):
                trace.commands(text)

    def test_el0_requires_all_registers_and_user_mode(self):
        pcs = {'init_start': 1, 'job_start': 2, 'init_receipt': 3, 'job_receipt': 4}
        row = ' PC=0000000000000003 '+' '.join(f'X{i:02d}={i:016x}' for i in range(8))
        row += '\nPSTATE=0000000000000000 ---- EL0t  BTYPE=0\n'
        self.assertEqual(trace.user_rows(row, pcs), [('init_receipt', tuple(range(8)))])
        for bad in (row.replace('EL0t', 'EL1t'), row.replace('X03', 'X00'), row.replace('X07', 'X08'),
                    row.replace('03 X00', '05 X00'), row.partition('PSTATE')[0]):
            with self.subTest(row=bad), self.assertRaises(ValueError):
                trace.user_rows(bad, pcs)
        with self.assertRaises(ValueError):
            trace.user_rows(row, pcs | {'job_receipt': 3})

    def test_pid1_children_pipe_wait_and_apfs(self):
        ident = struct.pack('<QQ', 777, 888)
        zero = (0,)*8
        rows = []

        def report(*xs, who='init_receipt'):
            rows.append((who, xs+zero[len(xs):]))

        def job(pid):
            report(who='job_start')
            report(32, pid, 1, 777, 888, who='job_receipt')
            report(48, pid, 0x1700, 16, 1)
            report(49, 777, 888, pid, 1)

        report(who='init_start')
        report(1, 1)
        report(2, 0, 52)
        report(3, 0x6e6977726144, 0x302e352e3532, 0, 4096, 2, 536870912, 1)
        report(4, 1, 777, 888)
        job(2)
        for i in range(1, 7):
            report(64, i, 1, 777, 888)
        job(3)
        report(80, 30)
        for _ in range(2):
            report(81, 1, 777, 888)
            report(82, 1, 777, 888, 16)
        for i in range(7, 13):
            report(64, i, 1, 777, 888)
        self.assertEqual(len(rows), SAMPLE['cases']['dual']['observed_el0_checkpoints'])
        self.assertEqual(trace.verify_receipts(rows, ident, 2, True, [2, 12]), 12)
        for i, (name, regs) in enumerate(rows):
            with self.subTest(index=i), self.assertRaises(ValueError):
                trace.verify_receipts(rows[:i]+rows[i+1:], ident, 2, True, [2, 12])
            with self.subTest(changed=i), self.assertRaises(ValueError):
                trace.verify_receipts(rows[:i]+[(name, regs[:2]+(regs[2]^1,)+regs[3:])]+rows[i+1:],
                                      ident, 2, True, [2, 12])
        for args in ((ident, 1, True), (ident, 2, False), (ident[::-1], 2, True), (bytes(16), 2, True)):
            with self.subTest(args=args), self.assertRaises(ValueError):
                trace.verify_receipts(rows, *args, [2, 12])

    def test_arm_comparison_excludes_only_the_seed(self):
        cases = {}
        path = 'EFI/UniXNU/'
        for i, name in enumerate(guest.CASES):
            cases[name] = {'efi_tree_normalized': {path+'unixnu.toml': name if name in ('dual', 'foreign') else 'a',
                           path+'Payloads/kernel.macho.adt': name == 'dual',
                           path+'Payloads/kernel.macho.trustcache': name == 'stock', 'kernel': 'same'},
                           'seed_sha256': i, 'commands': ['echo '+name, 'ticks'], 'fileset_sha256': 'same',
                           'irq': SAMPLE['cases'][name]['irq'],
                           'events': guest.smp.DUAL_PATH if name == 'dual' else guest.smp.SINGLE_PATH}
        guest.compare(cases)
        for name in ('dual', 'stock', 'foreign'):
            for target in ('kernel', path+'unixnu.toml', path+'Payloads/kernel.macho.adt',
                           path+'Payloads/kernel.macho.trustcache'):
                bad = copy.deepcopy(cases)
                bad[name]['efi_tree_normalized'][target] = (cases['single']['efi_tree_normalized'][target]
                    if bad[name]['efi_tree_normalized'][target] != cases['single']['efi_tree_normalized'][target]
                    else 'unreviewed')
                with self.subTest(name=name, target=target), self.assertRaises(ValueError):
                    guest.compare(bad)
        cases['foreign']['seed_sha256'] = cases['dual']['seed_sha256']
        with self.assertRaises(ValueError):
            guest.compare(cases)

    def test_no_generic_trust_input_or_borrowed_devices(self):
        with self.assertRaises(ValueError):
            guest.development_bundle(b'not a verified bundle')
        for key, (digest, cdhash, path) in guest.PROGRAMS.items():
            program = SAMPLE['programs'][key]
            self.assertEqual((digest, cdhash, path), (program['sha256'], program['cdhash'], program['path']))
        for other in ({}, {'virt_ro': True}, {'md': 'hfs'}, {'apfs_case': 'other'},
                      {'apfs_case': 'match', 'virt_smp': True, 'virt_xcall': 1},
                      {'commit': ('create', bytes(32))}, {'apfs_case': 'match', 'store_case': 'create'}):
            with self.subTest(other=other), self.assertRaises(ValueError):
                c2.stage(None, None, True, virt_init=True, **other)
        for path in (ROOT, ROOT/'build', ROOT/'probe'):
            with self.assertRaises(ValueError):
                guest.private_work(path)
        self.assertEqual(SAMPLE['cases']['stock']['observed_el0_checkpoints'], 0)
        self.assertEqual(SAMPLE['cases']['stock']['module_count'], 3)
        self.assertFalse(SAMPLE['cases']['foreign']['apfs_mounted_rw'])
        self.assertFalse(any(SAMPLE[k] for k in ('surface_executed', 'usb_staged', 'install_ready', 'erase_authorized')))
