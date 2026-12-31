"""Interrupted post-rename writes and independent read-only remounts."""
import copy
import hashlib
import json
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import virt_barrier as b
import virt_recover as reader
from virt_ticket import commit, data, guest, sha


def check_record(test, run):
    canonical = (json.dumps(run['results'], sort_keys=True, indent=2)+'\n').encode()
    test.assertEqual(hashlib.sha256(canonical).hexdigest(), run['verified_sha256'])


class Barriers(unittest.TestCase):
    def test_independent_runs(self):
        self.assertEqual(sha(reader.REF), reader.PIN)
        sample = json.loads(reader.REF.read_text())
        self.assertEqual(sample['order'], list(b.CASES))
        self.assertEqual(sample['init'], list(guest.BARRIER_INIT))
        first, second = sample['runs']
        self.assertNotEqual(first['results']['efi'], second['results']['efi'])
        for run in sample['runs']:
            check_record(self, run)
            arms = run['results']['boots']
            b.compare(arms)
            for field, value in [('overlay_pages', 2), ('commands', 305), ('writes', 6), ('flushes', 3),
                                 ('receipts', arms['file']['receipts']), ('block0', b.PAIR), ('written_pair', None),
                                 ('qemu_pid', arms['file']['qemu_pid']), ('unmount_entered', True),
                                 ('successor_published', True), ('controller_stopped', True)]:
                bad = copy.deepcopy(arms)
                bad['full'][field] = value
                with self.subTest(field=field), self.assertRaises(ValueError):
                    b.compare(bad)

    def test_boundary(self):
        boot_id = bytes(range(16))
        lo, hi = struct.unpack('<QQ', boot_id)
        for mode, case in enumerate(b.CASES):
            rows = guest.trace.bootstrap_receipts(boot_id, 1)[:-4]
            rows += [('init_receipt', (64, n, 1, lo, hi, 0, 0, 0)) for n in (1, 2)]
            rows += [('init_receipt', (tag, m, 1, status, 0, 0, 0, 0)) for tag, m, status in
                     ((96, 1, 1), (102, mode, 1), (103, mode, 0))]
            self.assertEqual(b.check_rows(rows, boot_id, case)[1], [103, mode, 1, 0])
            for pos in (-1, -2):
                for i in range(8):
                    bad = rows.copy()
                    name, r = bad[pos]
                    bad[pos] = name, r[:i]+(r[i]^1,)+r[i+1:]
                    with self.subTest(case=case, pos=pos, index=i), self.assertRaises(ValueError):
                        b.check_rows(bad, boot_id, case)
            path = b.program_path(case)
            self.assertEqual(path[-4:], ['init_receipt', '_sys_close', '_write', '_cnwrite'])
            self.assertEqual(path.count('_sp11_nvme_write'), 16 if case in b.META else 2)

    def test_writer_commands(self):
        for case in b.CASES:
            ops = b.commands(case)
            self.assertEqual(ops[:305], b.cut.prefix())
            self.assertEqual(len(ops), 319 if case in b.META else 305)
            self.assertEqual(b.check_bus(case, '', '\n'.join(data.bus_lines(ops))), ops)
            if case in b.META:
                self.assertEqual(ops[-2:], [(1, 32800, 8), (1, 32776, 8)])
            for bad in (ops[:-1], ops+[(0, 0, 0)], ops[:-2]+ops[-2:][::-1], ops+[(1, 32784, 8)]):
                with self.assertRaises(ValueError):
                    b.check_bus(case, '', '\n'.join(data.bus_lines(bad)))

    def test_mount_not_inferred_from_superblock(self):
        for case in b.CASES:
            found = case in b.META
            xid, at, desc, idx = (5, 1, 0, 14) if found else (4, 7, 6, 10)
            line = f'nx_mount:1506: disk1 checkpoint search: largest xid {xid}, best xid {xid} @ {at}\n'
            reload = 'nx_mount:1508: disk1 reloading after unclean unmount, checkpoint xid 5, superblock xid 4\n'
            text = line+reload*found+f'nx_mount:1533: disk1 stable checkpoint indices: desc {desc} data {idx}\n'
            self.assertEqual(reader.selection(text, case), xid)
            for bad in (text.replace('disk1', 'disk0'), line+text, text.replace('best xid', 'bad xid'),
                        text.replace(reload, '') if found else text+reload):
                with self.assertRaises(ValueError):
                    reader.selection(bad, case)

    def test_readonly_remount(self):
        sample = json.loads((ROOT/'evidence/darwin-recover-ro-tcg.json').read_text())
        check_record(self, sample)
        result = sample['results']
        self.assertEqual(result['source'], reader.PIN)
        src = json.loads(reader.REF.read_text())['runs'][0]['results']['boots']
        self.assertEqual(sample['serial_tx'], ['df', 'get', 'df', 'job', 'ticks'])
        self.assertEqual(sample['init'], list(guest.RECOVER_INIT))
        self.assertEqual(sample['probe'], sha(ROOT/'probe/virt_recover.inc'))
        self.assertFalse(sample['write_fence_armed'] or sample['writable_cold_resume'] or sample['install_ready'])
        for case, row in result['boots'].items():
            self.assertEqual(src[case]['output'], row['input'])
            self.assertEqual(row['input'], row['output'])
            self.assertEqual(row['store_events'], [[1, 2, 0, 292], [2, 6, 0, 0], [3, 0, 0, 1]])
            self.assertTrue(row['read_only'])
            self.assertFalse(row['writes'] or row['flushes'] or row['temporary'] or row['unmount_flags'])
            saved = case in b.META
            self.assertEqual((row['superblock_xid'], row['selected_xid'], row['saved'], row['bytes_verified'], row['eof']),
                             (4, 4+saved, saved, 4096*saved, saved))
            ops = commit.prefix_ops()
            headers = ops[:2]
            ops += headers+[(2, commit.FIRST+p*8, n*8) for p, n in reader.ranges(case)]+headers
            body = '\n'.join(data.bus_lines(ops))
            self.assertEqual(reader.bus(case, '', body, ''), row['reads'])
            for args in [('pci_nvme_write', body, ''), ('', body, 'pci_nvme_read'), ('', body+'\npci_nvme_flush_ns', ''),
                         ('', '\n'.join(data.bus_lines(ops[:-3]+headers)), '')]:
                with self.assertRaises(ValueError):
                    reader.bus(case, *args)

    def test_no_write_provider(self):
        src = reader.controller((ROOT/'probe/virt_commit.cpp').read_text())
        self.assertEqual(hashlib.sha256(src.encode()).hexdigest(), reader.PINS['virt_commit.cpp'])
        for name in ('sp11_nvme_arm_write_fence(', 'sp11_nvme_write(', 'sp11_nvme_flush('):
            self.assertNotIn(name, src)
        self.assertIn('qualified && !failed ? 1 : 0', src)
        for args in ({'cycle': True}, {'recover': 1}, {'barrier': True}, {'view': True}):
            with self.assertRaises(ValueError):
                guest.program_pins(True, **({'recover': True} | args))
        with self.assertRaises(ValueError):
            guest.program_pins(False, recover=True)
