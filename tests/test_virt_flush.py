"""Offline controls for the third explicit Flush; no private run logs, devices or VM."""
import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import virt_flush_detach as stop
import virt_flush_io as io
import virt_flush_pilot as pilot
import virt_flush_trace as audit
import virt_flush_verify as writer
from r0 import sha
from virt_detach_trace import Row


def row(key, *args, lr=0x1000):
    return Row(key, args+(0,)*(29-len(args))+(0x8000, lr), 0x8000, 0x204)


def driver():
    ops, bus = audit.groups()
    keys = {k: io.last.BASE+v[0] for k, v in io.last.RETURNS.items()} | {'write.ret': 0x2000}
    pos = 8
    rows, sections, at = [], [], {}
    for cid, (op, lba, count) in enumerate(ops, 5):
        at[cid] = len(rows)
        length = 3+int(bool(op))+2*(cid == 338)
        sections.append('\n'.join(bus[pos:pos+length]))
        pos += length
        if cid == 7:
            rows.append(row(audit.PARSE, 1))
            continue
        if op == 0:
            key = 'final.flush' if cid == 338 else 'setup.flush'
        elif op == 1:
            key = 'write.ret'
        elif cid in (5, 297, 304):
            key = 'gpt.first'
        elif cid in (6, 298, 305):
            key = 'gpt.last'
        elif 8 <= cid <= 39:
            key = 'gpt.scan'
        else:
            key = 'store.read' if cid == 299 else 'initial.read'
        rows.append(row((audit.FLUSH, audit.WRITE, audit.READ)[op], 1, lba, count, lr=keys[key]))
        sections.append('')
        rows.append(row(key, 0xfffffff9 if cid == 338 else 0))
    return rows, sections, at, keys


class LastFlush(unittest.TestCase):
    def test_only_third_explicit_flush(self):
        ops, bus = audit.groups()
        self.assertEqual(len(ops), 334)
        self.assertEqual(ops, audit.trace.commands('clean')[:334])
        self.assertEqual([i for i, (op, _, _) in enumerate(ops, 5) if op == 0], [301, 303, 338])
        self.assertEqual(sum(op == 1 for op, _, _ in ops), 34)
        self.assertEqual(ops[322-5], (1, 32800, 8))
        self.assertEqual(bus[-5:], audit.TERMINAL)
        self.assertIn('nsid 0x1 sqid 1 opc 0x0', bus[-5])
        self.assertEqual(bus[-4], 'pci_nvme_flush_ns nsid 0x1')
        self.assertIn('nsid 0 status 0x280 opc 0x0', bus[-1])
        self.assertEqual(bus[:-3], list(audit.trace.expected_bus('clean'))[:len(bus)-3])
        self.assertEqual(io.RULE.count('event = "flush_to_disk"'), 3)
        self.assertNotIn('sector', io.RULE)
        self.assertIn('state = "3"\niotype = "flush"\nerrno = "5"\nonce = "on"', io.RULE)
        self.assertEqual(io.CONFIG, {'flush': io.RULE, 'control': ''})
        self.assertEqual([(s.count('w'), s.count('f')) for s in io.PREFIXES], [(1, 1), (2, 2), (34, 2), (34, 3)])
        self.assertEqual(writer.CONTROL, {'flush': [0, 0, 0, 1], 'control': [0]*4})
        for unknown in ('clean', 'late', 'restart', 'eio', 'latest'):
            with self.assertRaises(ValueError):
                io.recipe(ROOT, unknown, '0'*16)
        with self.assertRaises(ValueError):
            io.bind(ROOT, {}, 'flush', object())

    def test_bind_all_commands_to_calls(self):
        ops, bus = audit.groups()
        rows, sections, at, keys = driver()

        def check(events, parts):
            cpu = ''.join(' PC=\n'+s+'\n' for s in parts)
            audit.associate(cpu, events, keys, ops, bus)

        check(rows, sections)
        for cid in (5, 7, 8, 39, 40, 296, 299, 301, 303, 322, 337, 338):
            i = at[cid]
            for bad in ([], [rows[i], rows[i]], [rows[i]._replace(regs=(2,)+rows[i].regs[1:])]):
                with self.subTest(cid=cid), self.assertRaises(ValueError):
                    check(rows[:i]+bad+rows[i+1:], sections)
            wrong = sections.copy()
            wrong[i], wrong[i+1] = wrong[i+1], wrong[i]
            with self.subTest(cid=cid), self.assertRaises(ValueError):
                check(rows, wrong)
        for a, b in ((5, 6), (296, 299), (301, 338), (322, 323), (337, 338)):
            i, j = at[a], at[b]
            moved = sections.copy()
            moved[i], moved[j] = moved[j], moved[i]
            with self.assertRaises(ValueError):
                check(rows, moved)
            swapped = rows.copy()
            swapped[i+1], swapped[j+1] = swapped[j+1], swapped[i+1]
            if rows[i+1] != rows[j+1]:
                with self.assertRaises(ValueError):
                    check(swapped, sections)
        for i, expected in enumerate(audit.TERMINAL):
            for value in ('', expected+'\n'+expected, expected+' unknown'):
                changed = sections.copy()
                changed[-2] = changed[-2].replace(expected, value)
                with self.subTest(index=i), self.assertRaises(ValueError):
                    check(rows, changed)
        for bad in (row('final.flush', 0), row('final.flush', 0xffffffff), rows[-1]._replace(sp=0x9000),
                    rows[-1]._replace(psr=0x3c4), rows[-1]._replace(key='setup.flush')):
            with self.assertRaises(ValueError):
                check(rows[:-1]+[bad], sections)

    def test_readback_must_not_start(self):
        path = stop.path()
        self.assertEqual(len(path), 226)
        self.assertEqual(path[path.index(io.commit.STOP):], [io.commit.STOP, audit.FLUSH, io.commit.EVENT,
                         '_cycle_observe', io.commit.EVENT, '_cycle_observe', 'stop.ret', 'syscall.ret'])
        for name in (audit.READ, audit.ticket.OUT, audit.ticket.FINISH):
            self.assertNotIn(name, path)
        state = [(1, 1, 0, 292), (2, 3, 1, 49), (3, 34, 2, 1)]
        rows = []
        for i, (evt, observed) in enumerate(zip(state, stop.feedback.TRANSITIONS['eio'], strict=True)):
            if i == 1:
                rows.extend([row(audit.FLUSH), row('final.flush', 0xfffffff9)])
            rows.extend([row(io.commit.EVENT, *evt), row('_cycle_observe', *evt), row(stop.NOTIFY, *observed)])
        rows.append(row('stop.ret'))
        self.assertEqual(stop.transitions(rows), list(map(list, state)))
        for i, r in enumerate(rows):
            if r.key == audit.FLUSH:
                continue  # checked by associate, not the feedback producer
            for changed in ([], [row('final.read')], [row('bad')]):
                with self.subTest(pos=i), self.assertRaises(ValueError):
                    stop.transitions(rows[:i]+changed+rows[i+1:])
        for idx, bad in ((4, row('final.flush', 0)), (8, row(io.commit.EVENT, 3, 34, 3, 1)),
                         (10, rows[10]._replace(psr=0x3c4)), (10, rows[10]._replace(sp=0x9000))):
            with self.assertRaises(ValueError):
                stop.transitions(rows[:idx]+[bad]+rows[idx+1:])

    def test_pid1_failure_without_a_generic_qemu_diagnostic(self):
        token = '0123456789abcdef'
        base = 'df\n/  hfs  root_device  ro\n/System/Volumes/Data  '
        preamble = ('UEFI firmware (version 1)\nTCG-TICKET: generation 0\nTCG-RNG: test\n'
                    'Darwin 25.5.0  arm64   PID 1 running\nCPUs: 1   page bytes: 4096   memory MiB: 512\n'
                    +audit.guest.trace.READY+'\n')
        parts = [preamble, base+'apfs  /dev/disk1s1  rw\n', 'put '+token+'\n'+audit.STAGED+'\n'
                 'disk1s1 unmounting volume TCGData, requested by: launchd.denali (pid 1)\n'
                 '(numMountedAPFSVolumes 0)\nscratch unmounted; md0 visible\n'+audit.STATUS['eio']+'\n',
                 base+'hfs  root_device  ro\n', 'job\nchild exited 23; boot ID verified\n',
                 'ticks\ncompleted sleeps: 5\n', 'qemu-system-aarch64: terminating on signal 15 from pid 42 (<unknown process>)\n']
        text = audit.guest.trace.PROMPT.join(parts)
        self.assertEqual(audit.serial(text.encode(), token)[1], 5)
        for a, b in (('numMountedAPFSVolumes 0', 'numMountedAPFSVolumes 1'), ('scratch unmounted', 'scratch attached'),
                     ('signal 15', 'signal 9'), ('exited 23', 'exited 0'), ('sleeps: 5', 'sleeps: 4'),
                     (audit.STATUS['eio'], audit.STATUS['clean']), (audit.STAGED, 'saved: 4096'),
                     (audit.STAGED, audit.STAGED+'\ndisk1: I/O error.'), (audit.STAGED, audit.STAGED+'\naio failed:')):
            with self.subTest(a=a), self.assertRaises(ValueError):
                audit.serial(text.replace(a, b).encode(), token)

    def test_interrupted_pair_is_not_a_qualification(self):
        doc = json.loads((ROOT/'evidence/darwin-last-flush-pilot.json').read_bytes())
        self.assertEqual(doc['capture_exit'], 1)
        self.assertEqual(doc['capture_files'], pilot.PINS)
        self.assertEqual(doc['control_prefix']['controller_reads_in_prefix'], 153)
        self.assertEqual(doc['control_prefix']['last_traced_completion_cid'], 157)
        self.assertNotIn('run.json', doc['logs']['control'])
        self.assertIs(doc['control_prefix']['completed'], False)
        for k in ('paired_verification', 'guest_recipe_rebuilt', 'old_guest_substituted', 'cold_reader_run',
                  'saved_file_verified_by_mount', 'install_ready', 'erase_authorized', 'hardware_execution'):
            self.assertIs(doc[k], False)
        for k, v in doc['sources'].items():
            self.assertEqual(sha(ROOT/k), v)
        for k, v in doc['logs'].items():
            self.assertEqual(hashlib.sha256(json.dumps(v, sort_keys=True).encode()).hexdigest(), pilot.FILES_PIN[k])
        self.assertEqual(doc['flush']['query_results'], [1, 3, 3])
        self.assertEqual(doc['flush']['vfs_returns']['_unmount'], 0)
        self.assertEqual(doc['flush']['cid338_status'], 0x280)
        self.assertEqual(doc['flush']['cid338_signed_w0'], -7)
        self.assertIsNone(doc['flush']['cid597_status'])
        self.assertEqual(doc['flush']['final_reads'], 0)
        self.assertIs(doc['flush']['out_digest'], False)
        with self.assertRaises(ValueError):
            writer.compare({'flush': doc['flush']})
