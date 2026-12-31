"""Distinguish residual pages from the live APFS namespace after a process cut."""
import hashlib
import json
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import virt_ticket_catalog as catalog
import virt_ticket_cut as cut
from virt_ticket import data, sha


def records(*, saved):
    for child, (parent, name) in catalog.NAMES.items():
        if child == 18 and not saved:
            continue
        label = name.encode()+b'\0'
        file = child in (17, 18)
        yield struct.pack('<QI', 9 << 60 | parent, len(label))+label, struct.pack('<QQH', child, 0, 8 if file else 4)
        head = bytearray(92)
        struct.pack_into('<QQ', head, 0, parent, child)
        struct.pack_into('<H', head, 80, (8 if file else 4) << 12)
        payload = label+bytes(-len(label) % 8)
        if file:
            payload += struct.pack('<5Q', 16 if child == 17 else 4096, 4096, 0, 0, 0)
        desc = struct.pack('<HHBBH', 1+file, len(payload), 4, 2, len(label))
        yield struct.pack('<Q', 3 << 60 | child), bytes(head)+desc+(b'\x08\x20\x28\0' if file else b'')+payload
        if child in (2, 16, 17):
            yield struct.pack('<Q', 4 << 60 | child)+b'\x15\0com.apple.provenance\0', b'\x02\0\x0b\0'+bytes(11)
        if file:
            yield struct.pack('<Q', 6 << 60 | child), struct.pack('<I', 1)
            yield struct.pack('<QQ', 8 << 60 | child, 0), struct.pack('<QQQ', 4096, 165 if child == 17 else 176, 0)


class InterruptedStore(unittest.TestCase):
    def test_catalog_ownership_requires_all_records(self):
        refs = [(165, 1, 17), (176, 1, 18)]
        clean, bare = list(records(saved=True)), list(records(saved=False))
        self.assertTrue(catalog.catalog(clean, refs))
        self.assertFalse(catalog.catalog(bare, refs[:1]))
        for i in range(len(clean)):
            for changed in (clean[:i]+clean[i+1:], clean+[clean[i]]):
                with self.subTest(i=i), self.assertRaises(ValueError):
                    catalog.catalog(changed, refs)
        for owners in (refs[:1], refs[::-1], [(165, 1, 17), (176, 1, 17)]):
            with self.assertRaises(ValueError):
                catalog.catalog(clean, owners)
        with self.assertRaises(ValueError):
            catalog.catalog(bare, refs)
        changed = [(k.replace(b'denali-el0.saved', b'denali-el0.other'), v) for k, v in clean]
        with self.assertRaises(ValueError):
            catalog.catalog(changed, refs)

    def test_exact_pre_detach_commands(self):
        ops = cut.prefix()
        self.assertEqual((len(ops), ops[-2:]), (305, [(1, 34192, 8), (1, 32776, 8)]))
        trace = '\n'.join(data.bus_lines(ops))
        self.assertEqual(cut.check_bus('', trace), ops)
        for bad in (ops[:-1], ops+[(0, 0, 0)], ops[:-2]+ops[-2:][::-1], ops+[(1, 32784, 8)]):
            with self.assertRaises(ValueError):
                cut.check_bus('', '\n'.join(data.bus_lines(bad)))
        with self.assertRaises(ValueError):
            cut.check_bus('pci_nvme_write', trace)

    def test_three_runs_and_eight_snapshots(self):
        summary = json.loads((ROOT/'evidence/darwin-ticket-catalog.json').read_text())
        self.assertEqual(summary['sources'], catalog.PINS)
        for name, pin in catalog.PINS.items():
            p = ROOT/'evidence'/(name+'.json')
            self.assertEqual(sha(p), pin)
            sample = json.loads(p.read_text())
            raw = (json.dumps(sample['results'], indent=2, sort_keys=True)+'\n').encode()
            self.assertEqual(sample['verified_sha256'], hashlib.sha256(raw).hexdigest())
        cut_sample = json.loads((ROOT/'evidence/darwin-ticket-cut-tcg.json').read_text())
        first, cold = (cut_sample['results']['boots'][k] for k in cut_sample['order'])
        self.assertEqual(first['host_signal'], 'SIGKILL')
        self.assertFalse(first['controller_stopped'] or first['unmount_entered'] or first['file_receipt_before_cut'])
        self.assertEqual(first['output'], cold['input'])
        self.assertEqual(cold['input'], cold['output'])
        self.assertEqual(cold['store_events'], [[1, 1, 15, 292], [2, 0, 0, 0], [3, 0, 0, 1]])
        rows = summary['current']
        self.assertEqual(len(rows), 9)
        for name, r in rows.items():
            saved = name in ('create', 'reopen', 'loss-create', 'loss-bad-claim')
            self.assertEqual(r['saved'], saved)
            self.assertEqual(r['records'], 13+4*saved)
            self.assertEqual(r['extents'], [[165, 1, 17]]+[[176, 1, 18]]*saved)
            self.assertFalse(r['temporary'])
            if name != 'seed':
                self.assertTrue(r['user_bytes_present'])
        self.assertEqual(rows['cut-create']['overlay_pages'], 2)
        self.assertEqual(rows['cut-create']['catalog_page'], rows['seed']['catalog_page'])
        self.assertEqual(rows['cut-create']['xid'], rows['seed']['xid'])
