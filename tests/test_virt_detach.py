"""No guest, scratch image, private ledger, or USB required."""
import copy
import hashlib
import json
import struct
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import virt_detach as audit
import virt_detach_io as capture
import virt_detach_mount as mount
import virt_detach_ro as ro
import virt_detach_trace as trace
from r0 import sha


def checkpoint(pc, sp, state, mode):
    regs = ' '.join(f'X{i:02d}={i:016x}' for i in range(31))
    return f' PC={pc:016x} {regs}  SP={sp:016x}\nPSTATE={state:016x} ---- {mode}  BTYPE=0\n'


class Detach(unittest.TestCase):
    def test_calls_and_stack(self):
        symbol = {'__start': trace.BASE+0x4b93488}
        pcs = {'job_start': 0x10000, 'job_receipt': 0x10004}
        head = checkpoint(0x4cb97488, 0x1000, 5, 'EL1h')
        first = checkpoint(pcs['job_start'], 0x108, 0, 'EL0t')
        note = checkpoint(pcs['job_receipt'], 0xe8, 0, 'EL0t')
        again = checkpoint(pcs['job_start'], 0x100, 0, 'EL0t')
        other = checkpoint(pcs['job_receipt'], 0xf0, 0, 'EL0t')
        self.assertEqual(len(trace.rows(head+first+note+again+other, symbol, pcs)), 5)
        for bad in (first, head+note, head+first+other, head+head, head.replace('X20=', 'X19='),
                    head+first.replace('EL0t', 'EL1t'), head+again+note,
                    head+first.split('PSTATE')[0], head.replace('4cb97488', '4cb98488')):
            with self.assertRaises(ValueError):
                trace.rows(bad, symbol, pcs)
        entry = trace.Row('enter', (0,)*29+(99, 100), 16, 0x204)
        ret = trace.Row('ret', (0xfffffff9,)+(0,)*28+(99, 77), 16, 0x204)
        self.assertEqual(trace.returns(entry, ret, 100), 0xfffffff9)
        for invalid in (ret._replace(sp=32), ret._replace(psr=0x3c4), ret._replace(regs=ret.regs[:29]+(1, 77))):
            with self.assertRaises(ValueError):
                trace.returns(entry, invalid, 100)
        with self.assertRaises(ValueError):
            trace.returns(entry, ret, 96)
        image = struct.pack('<II', 0x94000001, 0x17ffffff)
        capture.branch(image, 0, 4)
        capture.branch(image, 4, 0, 5)
        for args in ((0, 4, 5), (0, 8, 37), (4, 0, 37)):
            with self.assertRaises(ValueError):
                capture.branch(image, *args)

    def test_failed_completion_not_a_write_or_flush(self):
        clean = trace.commands('clean')
        failed = trace.commands('eio')
        self.assertEqual((len(clean), len(failed)), (593, 318))
        self.assertEqual(clean[:318], failed)
        self.assertEqual(clean[317:319], [(1, 32800, 8), (1, 32776, 8)])
        self.assertEqual(clean[-260], (0, 0, 0))
        self.assertEqual(sum(k == 2 for k, _, _ in clean[-259:]), 259)
        self.assertEqual([k for k in trace.path('eio') if k == 'direct.ret'], ['direct.ret']*14)
        self.assertEqual(trace.path('eio').count('write.ret'), 13)
        self.assertEqual(trace.path('clean').count('write.ret'), 28)
        self.assertEqual(trace.path('eio').count('commit.b'), 6)
        self.assertEqual(trace.path('clean').count('commit.b'), 14)
        self.assertNotIn(audit.ticket.OUT, trace.path('eio'))
        self.assertNotIn(audit.ticket.FINISH, trace.path('clean'))
        with self.assertRaises(ValueError):
            trace.commands('other')
        for case in capture.CASES:
            lines = list(trace.expected_bus(case))
            self.assertEqual(sum('enqueue_req_completion' in l for l in lines), 4+len(trace.commands(case)))
            self.assertEqual(sum('status 0x280' in l and 'enqueue_req_completion' in l for l in lines), int(case == 'eio'))
            body = '\n'.join(lines)
            with self.assertRaises(ValueError):
                trace.check_commands(case, '', body)
            early = '\n'.join(audit.data.bus_lines([(2, 0, 1)]*136))
            with patch.object(trace, 'FIRMWARE', hashlib.sha256(early.encode()).hexdigest()):
                self.assertEqual(trace.check_commands(case, early, body), trace.commands(case))
                for bad in (lines[:-1], lines+lines[-3:], lines[:9]+lines[10:], lines[:-2]+lines[-2:][::-1],
                            [v.replace('cid 322 ', 'cid 321 ') for v in lines],
                            [v.replace('lba 0x8020', 'lba 0x8008') for v in lines]):
                    with self.assertRaises(ValueError):
                        trace.check_commands(case, early, '\n'.join(bad))

    def test_cold_selection_and_preload(self):
        for case, (high, best, at, desc, index) in mount.CHOICE.items():
            log = (f'nx_mount:1506: disk1 checkpoint search: largest xid {high}, best xid {best} @ {at}\n'
                   f'nx_mount:1533: disk1 stable checkpoint indices: desc {desc} data {index}\n')
            self.assertEqual(mount.selection(log, case)['selected_xid'], best)
            for bad in (log+log, log.replace('disk1', 'disk0'), log.replace(' @ ', ' @ 0'),
                        log.replace('desc ', 'desc 9'), log+'disk1 reloading after unclean unmount'):
                with self.assertRaises(ValueError):
                    mount.selection(bad, case)
            ranges = mount.RANGES[case]
            bits = sum(1 << (i-2) for start, count in ranges[2:] for i in range(start, start+count))
            self.assertEqual(mount.preload(case, bits), ranges)
            for bit in (0, 1, 2, 165, 176, 178, 186, 8191, 8192):
                with self.subTest(case=case, bit=bit), self.assertRaises(ValueError):
                    mount.preload(case, bits ^ (1 << bit))
            prefix = audit.commit.prefix_ops()
            ops = prefix+prefix[:2]+[(2, audit.commit.FIRST+i*8, n*8) for i, n in ranges]+prefix[:2]
            body = '\n'.join(audit.data.bus_lines(ops))
            self.assertEqual(mount.bus('', body, '', ranges), 304)
            for early, inside, late in (('pci_nvme_flush', body, ''), ('', body, 'pci_nvme_read'),
                                        ('', body.replace('cid 5 ', 'cid 6 '), '')):
                with self.assertRaises(ValueError):
                    mount.bus(early, inside, late, ranges)
        with self.assertRaises(ValueError):
            ro.snapshot('latest')
        with self.assertRaises(ValueError):
            ro.bind({'argv': [ro.SLOT]}, object())

    def test_public_pair(self):
        report = json.loads((ROOT/'evidence/darwin-detach-tcg.json').read_bytes())
        self.assertFalse(any(report[k] for k in ('hardware_execution', 'erase_authorized', 'install_ready',
            'physical_power_loss', 'torn_write', 'writable_cold_resume', 'guest_shutdown', 'successor_published')))
        self.assertEqual(report['writer']['verified_sha256'], ro.PIN)
        self.assertEqual(report['reader']['results']['source'], ro.PIN)
        self.assertEqual(report['injection'], capture.fault.CONFIG)
        self.assertEqual(report['reader_reference_sha256'], ro.reader.READER_PIN)
        self.assertEqual(report['writer_inputs'], capture.PINS)
        for name, digest in report['sources'].items():
            self.assertEqual(sha(ROOT/name), digest)
        for kind in ('writer', 'reader'):
            record = report[kind]
            encoded = (json.dumps(record['results'], sort_keys=True, indent=2)+'\n').encode()
            self.assertEqual(hashlib.sha256(encoded).hexdigest(), record['verified_sha256'])
        writers = report['writer']['results']['boots']
        readers = report['reader']['results']['boots']
        audit.compare(writers)
        mount.compare(readers, writers)
        for case in capture.CASES:
            self.assertEqual(readers[case]['reads_before_controller'], 98)
            self.assertEqual(writers[case]['firmware_reads'], 136)
            self.assertEqual(readers[case]['input'], writers[case]['output'])
            self.assertEqual(writers[case]['vfs_returns']['_unmount'], 0)
            self.assertEqual(readers[case]['saved'], case == 'clean')
            for key, value in {'commands': 317, 'submitted_writes': 17, 'completed_writes_ok': 19, 'cid322_status': 1,
                               'direct_returns': [], 'ramblock_errors': 1, 'store_events': [], 'ticket_events': [],
                               'controller_stopped': False, 'final_readback': 258, 'unmount_flags': 1, 'wait_mode': 2,
                               'bus_master_disabled': False, 'md0_restored': False, 'successor_published': True,
                               'job_exit_after_stop': 1, 'vfs_returns': {'_unmount': 0}, 'overlay_pages': 18}.items():
                bad = copy.deepcopy(writers)
                bad[case][key] = value
                with self.subTest(arm=case, key=key), self.assertRaises(ValueError):
                    audit.compare(bad)
            for key, value in {'qemu_pid': writers[case]['qemu_pid'], 'unmount_flags': 1, 'writes': 1, 'flushes': 1,
                               'reads': 303, 'saved': case == 'eio', 'temporary': True, 'preload': [], 'selected_xid': 5,
                               'bytes_verified': 1, 'ram_read': [[1408, 1]], 'input': 'other', 'output': 'other',
                               'store_events': [], 'read_only': False, 'desc': 0}.items():
                bad = copy.deepcopy(readers)
                bad[case][key] = value
                with self.subTest(arm=case, key=key), self.assertRaises(ValueError):
                    mount.compare(bad, writers)
