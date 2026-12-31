"""Negative controls and synthetic register rows only; no guest, workspace or qualification file."""
import copy
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import virt_preflight_verify as verify
from virt_detach_trace import Row
from virt_preflight_verify import audit, gate, io, layout, ticket


def row(key, *, x0=0, x2=0, x8=0, x25=0, number=0, frame=1, lr=0):
    values = [0]*31
    values[0], values[2], values[8], values[25] = x0, x2, x8, x25
    values[26:28] = [number]*2
    values[29:] = [frame, lr]
    return Row(key, tuple(values), frame*16, 0x204)


def change(item, field):
    vals = list(item.regs)
    vals[field] ^= 1
    return item._replace(regs=tuple(vals))


def calls(clean):
    # Just the dispatch edges. The full verifier separately requires the literal console and VFS paths.
    result = []
    counts = {274: 4 if clean else 5, 345: 7 if clean else 12}
    order = sorted(set(audit.DISPATCH)-{55, 59, 90})+[90, 59]*2+[55]*clean
    for number in order:
        proc = 8 if number in (59, 90) else 7
        for _ in range(counts.get(number, 1)):
            result += [row('_unix_syscall', x2=proc, x25=number),
                       row(audit.DISPATCH[number], x0=0 if number == 90 else proc, number=number, lr=42)]
    return result


def callback():
    base, k = layout.BASE, gate.ACTION
    lr = base+layout.CALLBACK
    return [row('init_receipt'), row('_unix_syscall'), row('_reboot', lr=42),
            row('_PEHaltRestart', x0=1, lr=43), row('_PEHaltRestartInternal', x0=1, lr=43),
            row(k, x0=1, frame=2, lr=lr), row('gate.type', x0=1, frame=2, lr=lr),
            row('gate.ram', x0=1, frame=2, lr=lr), row('gate.ready', x0=1, frame=2, lr=lr),
            row('gate.allow', x0=1, frame=2, lr=lr, x8=1), row('_sp11_power_dispatch', frame=2, lr=lr),
            row('_cycle_invoke', frame=2, lr=lr), row(ticket.FINISH, frame=3, lr=base+layout.INVOKE+0x40),
            row(ticket.EVENT, frame=4, lr=base+layout.PUBLICATION),
            row('_cycle_hvc', frame=3, lr=base+layout.INVOKE+0x50)]


class PreflightVerify(unittest.TestCase):
    def test_reboot_must_be_the_only_last_55_and_use_the_same_process(self):
        s = {'syscall.ret': 42}
        for case in io.CASES:
            good = case == 'clean'
            events = calls(good)
            proof = audit.dispatches(events, s, case)
            self.assertEqual(proof['reboot_calls'], int(good))
            self.assertEqual(proof['receipt_queries'], 4 if good else 5)
            self.assertEqual(proof['statfs_calls'], 7 if good else 12)
            for i, r in enumerate(events):
                fields = (2, 25) if i % 2 == 0 else (0, 26, 27, 30)
                for field in fields:
                    if r.key == 'syscall.ret' and field == 30:
                        continue  # No traced dup2 entry; no claim about LR here.
                    with self.subTest(case=case, i=i, field=field), self.assertRaises(ValueError):
                        audit.dispatches(events[:i]+[change(r, field)]+events[i+1:], s, case)
            extra = calls(True)[-2:]
            for malformed in (events+extra, events+extra[:1], events+extra[1:], extra+events, events[:-2],
                              events+[row('_reboot')], events+[row('_unix_syscall', x2=7, x25=77), row('other', number=77)]):
                with self.assertRaises(ValueError):
                    audit.dispatches(malformed, s, case)
            for i, r in enumerate(events):
                if r.key in ('_unmount', '_reboot', '_statfs64', audit.QUERY):
                    swapped = [change(events[i-1], 2), change(r, 0)]
                    with self.subTest(case=case, other_proc=i), self.assertRaises(ValueError):
                        audit.dispatches(events[:i-1]+swapped+events[i+1:], s, case)

    def test_restart_callback_requires_this_build_and_all_three_gate_loads(self):
        s = {'syscall.ret': 42, gate.SPIN: 43}
        events = callback()
        check = verify.restart_callback
        self.assertEqual(check(events, s)['callback_path'], gate.GATES['clean'])
        for i, event in enumerate(events[2:], 2):
            for field in (30, 29, 0, 1, 8):
                if field == 29 and i in (2, 13) or field == 0 and not 3 <= i <= 9:
                    continue
                if field == 8 and i not in (7, 8, 9) or field == 1 and i != 4:
                    continue
                with self.subTest(position=i, field=field), self.assertRaises(ValueError):
                    check(events[:i]+[change(event, field)]+events[i+1:], s)
            if i >= 3:
                with self.assertRaises(ValueError):
                    check(events[:i]+[event._replace(psr=0x3c4)]+events[i+1:], s)
        for extra in (*layout.GATES, *gate.FINAL):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                check(events[:3]+[row(extra)]+events[3:], s)
        for i, old in ((5, layout.prior.CALLBACK_LR), (12, layout.prior.io.INVOKE+0x40),
                       (13, layout.prior.EVENT_LR), (14, layout.prior.io.INVOKE+0x50)):
            regs = (*events[i].regs[:30], layout.BASE+old)
            with self.assertRaises(ValueError):
                check(events[:i]+[events[i]._replace(regs=regs)]+events[i+1:], s)

    def test_fixed_efi_config_and_exact_request_prefix(self):
        previous = io.references()['writer']['results']['efi']
        expected = io.expected_efi()
        self.assertEqual(len(expected), 7)
        self.assertEqual({k.rsplit('/', 1)[1] for k in expected if expected[k] != previous[k]},
                         {'kernel.macho', 'kernel.macho.trustcache', 'scratch.bin'})
        self.assertEqual(expected['EFI/UniXNU/Payloads/kernel.macho'], layout.FILESET)
        self.assertEqual(io.CONFIG, {'flush': io.original.flush.RULE, 'clean': ''})
        for bad in (b'', bytes(451264), b'other'):
            with self.assertRaises(ValueError):
                io.bundle(bad)
        token = 'f'*16
        common = []
        for case in io.CASES:
            rec = {'manifest': layout.MANIFEST, 'serial_tx': audit.requests(case, token), 'efi': expected}
            common.append(io.common(rec, case, token))
            for i in range(len(rec['serial_tx'])):
                bad = copy.deepcopy(rec)
                bad['serial_tx'][i] = 'ticks' if i != 4 else 'restart'
                with self.subTest(case=case, command=i), self.assertRaises(ValueError):
                    io.common(bad, case, token)
            with self.assertRaises(ValueError):
                io.common(rec | {'manifest': io.PIN}, case, token)
            for challenge in ('', 'f'*15, 'f'*17, 'f'*15+'\n', 'F'*16, '0'*16):
                with self.assertRaises(ValueError):
                    io.common(rec, case, challenge)
        self.assertEqual(*common)
        self.assertEqual(len(common[0]['serial_tx']), 6)
        with self.assertRaises(ValueError):
            io.private(ROOT)
        with self.assertRaises(ValueError):
            io.transport([], {}, {}, {})

    def test_prior_results_cannot_be_requalified_as_preflight(self):
        restart = json.loads(io.REFERENCE.read_bytes())['results']['boots']
        flush = io.references()['writer']['results']['boots']
        for prior in (restart, {'flush': flush['flush'], 'clean': flush['control']}, {}, {'flush': restart['flush']}):
            with self.assertRaises(ValueError):
                verify.compare(prior)
        for case in io.CASES:
            with self.assertRaises(ValueError):
                verify.controller('', [], {k: layout.BASE+v[0] for k, v in layout.late.RETURNS.items()}, case)
