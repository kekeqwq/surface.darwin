"""No guest, private store, device or firmware required."""
import copy
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import virt_feedback as build
import virt_feedback_io as io
import virt_feedback_ro as ro
import virt_feedback_trace as check
import virt_feedback_verify as verify
from r0 import sha
from virt_detach_trace import Row


def record(name, *args, lr=0x1000, sp=0x8000):
    return Row(name, args+(0,)*(29-len(args))+(sp, lr), sp, 0x204)


class Feedback(unittest.TestCase):
    def test_shared_handler_and_pid1(self):
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp)/'control'
            for opt in ('-O0', '-O2'):
                subprocess.run(['cc', '-std=c11', opt, '-Wall', '-Wextra', '-Werror', '-I', ROOT/'probe',
                                ROOT/'probe/test_feedback.c', '-o', exe], check=True, timeout=30)
                subprocess.run([exe], check=True, timeout=10)

    def test_isolation(self):
        src = build.source()
        self.assertEqual(hashlib.sha256(src.encode()).hexdigest(),
                         'eaec15484539edf9870dc0990251e5287c718d7f331f505585eba8efb44dd880')
        self.assertNotIn('saved: 4096', src)
        self.assertEqual(src.count('check(127,IO(159,DATA,0,0),0);'), 1)
        self.assertLess(src.index('REPORT(0x62,'), src.index('finish_feedback();'))
        self.assertEqual(build.power().replace('#include "virt_feedback.inc"\n', '').replace(
            '    denali_feedback_observe(kind, a, b, c);\n', ''), build.ticket.dispatch())
        self.assertNotEqual(build.INIT[0], build.guest.CYCLE_INIT[0])
        self.assertEqual(build.INIT[2], build.guest.INIT)
        with self.assertRaises(ValueError):
            build.bundle(bytes(451264))
        for bad in (1, True, 'ticket'):
            with self.assertRaises(ValueError):
                build.store.build(ROOT, ROOT, feedback=bad)
            with self.assertRaises(ValueError):
                build.store.stage(ROOT, ROOT, 'reopen', b'', feedback=bad)
        with self.assertRaises(ValueError):
            io.private(ROOT)
        self.assertEqual(io.reference()['boots']['eio']['cid322_status'], 0x280)

    def test_transitions_are_attached_to_controller_events(self):
        for case in io.CASES:
            sequence = []
            for args, note in zip(check.previous.STATES[case], check.TRANSITIONS[case], strict=True):
                sequence.extend([record(io.commit.EVENT, *args), record('_cycle_observe', *args), record(io.NOTIFY, *note)])
            classic = check.observers(sequence, case)
            self.assertEqual(len(classic), 6)
            self.assertTrue(all(row.key != io.NOTIFY for row in classic))
            for i, item in enumerate(sequence):
                for changed in (None, item._replace(regs=(9,)+item.regs[1:])):
                    with self.subTest(case=case, event=i), self.assertRaises(ValueError):
                        check.observers(sequence[:i]+([changed] if changed else [])+sequence[i+1:], case)
            for bad in (sequence[::-1], sequence*2, sequence[:8]+[sequence[8]._replace(sp=0x8100)],
                        sequence[:8]+[sequence[8]._replace(psr=0x3c4)]):
                with self.assertRaises(ValueError):
                    check.observers(bad, case)

    def test_original_sysctl_and_read_only_mac_arguments(self):
        s = {'syscall.ret': 0x1000, 'copy.ret': 0x1010}
        for case in io.CASES:
            pre, done, decision, again = check.user_events(case)
            def query(words):
                return [record('_unix_syscall'), record(io.QUERY, 33, *([0]*25), 274, 274),
                        record(io.MAC, 0, 1, 2, 2, 0x8000, 4, 0, 0), record(io.HANDLER),
                        record(io.COPY, words[2], words[2], 4, 0, lr=0x1010), record('copy.ret'),
                        record('syscall.ret'), record('init_receipt', *words)]
            rows = [record(io.NOTIFY), *query(pre), record('init_receipt', 96), record('init_receipt', 97),
                    record('_unmount', 33), record('stop.ret'), record('init_receipt', 98), *query(done),
                    record('init_receipt', *decision), record('job_receipt'), record('init_receipt', 49), *query(again)]
            self.assertEqual(check.queries(rows, case, s)['reported_checked'], case == 'clean')
            for i, row in enumerate(rows):
                if row.key == io.MAC:
                    bad = {3: 1, 4: 0, 5: 3, 6: 1, 7: 4}
                elif row.key == io.QUERY:
                    bad = {0: 4, 26: 202, 27: 0, 30: 0}
                elif row.key == io.COPY:
                    bad = {0: 0, 1: 0, 2: 8, 3: 5, 30: 0}
                elif row.key == 'syscall.ret':
                    bad = {0: 5}
                elif row.key == 'init_receipt' and row.rc in (104, 105):
                    bad = {1: 7, 2: 9, 5: 1}
                else:
                    continue
                for index, value in bad.items():
                    regs = list(row.regs)
                    regs[index] = value
                    with self.subTest(case=case, row=i, reg=index), self.assertRaises(ValueError):
                        check.queries(rows[:i]+[row._replace(regs=tuple(regs))]+rows[i+1:], case, s)
            for key in (io.MAC, io.HANDLER, 'stop.ret', 'job_receipt'):
                with self.assertRaises(ValueError):
                    check.queries([r for r in rows if r.key != key], case, s)

    def test_ledger_projection(self):
        doc = json.loads((ROOT/'evidence/darwin-feedback-tcg.json').read_bytes())
        for name, digest in doc['sources'].items():
            self.assertEqual(sha(ROOT/name), digest)
        for kind in ('writer', 'reader'):
            rec = doc[kind]
            raw = (json.dumps(rec['results'], sort_keys=True, indent=2)+'\n').encode()
            self.assertEqual(hashlib.sha256(raw).hexdigest(), rec['verified_sha256'])
        self.assertEqual(doc['writer']['results']['manifest'], io.PIN)
        self.assertEqual(doc['writer']['results']['reference'], io.REF_PIN)
        self.assertEqual(doc['reader']['results']['source'], doc['writer']['verified_sha256'])
        writers = doc['writer']['results']['boots']
        verify.compare(writers)
        readers = doc['reader']['results']['boots']
        ro.compare(readers, writers)
        self.assertEqual(doc['writer']['verified_sha256'], ro.PIN)
        with self.assertRaises(ValueError):
            ro.snapshot('latest')
        with self.assertRaises(ValueError):
            ro.bind({'argv': [ro.SLOT]}, object())
        for k in ('install_ready', 'erase_authorized', 'writable_cold_resume', 'hardware_execution', 'guest_shutdown',
                  'successor_published', 'production_error_propagation', 'power_loss_test', 'unmount_result_modified'):
            self.assertIs(doc[k], False)
        for case in io.CASES:
            checked = case == 'clean'
            arm = writers[case]
            reader = doc['reader']['results']['boots'][case]
            self.assertEqual(arm['vfs_returns']['_unmount'], 0)
            self.assertEqual(arm['query_results'], [1, 2, 2] if checked else [1, 3, 3])
            self.assertEqual(arm['reported_checked'], reader['saved'])
            self.assertEqual(reader['input'], arm['output'])
            self.assertEqual(reader['output'], reader['input'])
            self.assertEqual(reader['bytes_verified'], 4096*checked)
            self.assertEqual(reader['writes']+reader['flushes'], 0)
            for k, val in {'input': 'old', 'selected_xid': 5, 'saved': not checked, 'writes': 1, 'flushes': 1,
                           'read_only': False, 'eof': not checked, 'qemu_pid': arm['qemu_pid']}.items():
                bad = copy.deepcopy(readers)
                bad[case][k] = val
                with self.subTest(case=case, reader=k), self.assertRaises(ValueError):
                    ro.compare(bad, writers)
            for k, val in {'reported_checked': not checked, 'query_results': [1, 1, 1], 'sysctl': 202,
                           'query_returns': [0, 5, 0], 'copyout_sizes': [4, 8, 4], 'transitions': [],
                           'status_message': 'saved', 'confirmation_after_stop': False, 'rechecked_after_job': False,
                           'unmount_trace_with_feedback': 0, 'successor_published': True,
                           'output': io.reference()['boots'][case]['output']}.items():
                bad = copy.deepcopy(writers)
                bad[case][k] = val
                with self.subTest(case=case, key=k), self.assertRaises(ValueError):
                    verify.compare(bad)
