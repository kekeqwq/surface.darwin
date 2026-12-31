"""Lookup and mount-identity controls without a private build, SDK or guest disk."""
import copy
import hashlib
import json
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import virt_darwin as guest
import virt_darwin_view as view

EVIDENCE = json.loads((ROOT/'evidence/darwin-view-tcg.json').read_text())
RESULTS = EVIDENCE['results']
OBS = EVIDENCE['observations']


class ViewLookup(unittest.TestCase):
    def test_four_modes_same_images(self):
        raw = (json.dumps(RESULTS, sort_keys=True, indent=2)+'\n').encode()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), EVIDENCE['verified_sha256'])
        self.assertEqual(tuple(EVIDENCE['order']), view.CASES)
        view.compare(RESULTS)
        self.assertEqual(EVIDENCE['paths_at_root_and_view'], ['/'+path for path in view.PATHS])
        self.assertEqual(len(set(EVIDENCE['sentinel_sha256'].values())), 12)
        for i, case in enumerate(view.CASES):
            arm, sample = RESULTS[case], OBS[case]
            self.assertEqual(sample['mode'], f'tcgview={i+1}')
            self.assertEqual(arm['el0'], 66)
            self.assertEqual([tuple(row) for row in arm['mount_events']], view.mount_events(case))
            self.assertEqual(arm['fallbacks_during_exec'], [int(case == 'root')]*3)
            self.assertEqual(arm['total_traversals'], (0, 0, 6, 33)[i])
            self.assertEqual(sample['passes'], 2)
            self.assertEqual([row[4] for row in sample['columns']], arm['fallbacks_per_path'])
            self.assertEqual(''.join(row[0] for row in sample['columns']), arm['layers'].replace(' ', ''))
            log = '\n'.join(sample['console'])
            self.assertEqual(view.dialogue(log, case), arm['ticks'])
            for bad in (log.replace(arm['layers'], 'bad', 1), log.replace('23;', '0;'), log[:-1]):
                with self.subTest(case=case), self.assertRaises(ValueError):
                    view.dialogue(bad, case)
        self.assertEqual(OBS['merge']['columns'][10], ['D', 'hfs', 'hfs', 1, 2])
        self.assertEqual(OBS['cover']['columns'][10], ['-', None, None, None, 0])
        self.assertEqual(OBS['root']['columns'][4], ['R', 'hfs', 'apfs', 33, 2])
        self.assertEqual(RESULTS['root']['mount_events'][-2], [23, 33, 1, 0])
        self.assertFalse(any(EVIDENCE[k] for k in ('surface_executed', 'usb_staged', 'install_ready', 'erase_authorized')))

    def test_no_arm_or_program_swaps(self):
        for key in ('seed', 'qemu_pid'):
            arms = copy.deepcopy(RESULTS)
            arms['merge'][key] = arms['base'][key]
            with self.assertRaises(ValueError):
                view.compare(arms)
        for name in RESULTS['root']['guest']:
            arms = copy.deepcopy(RESULTS)
            arms['root']['guest'][name] = arms['base']['guest'][name] if name.endswith('toml') else 'wrong'
            with self.subTest(name=name), self.assertRaises(ValueError):
                view.compare(arms)
        for kwargs in ({'store': True}, {'store': False, 'cycle': True}, {'store': True, 'cycle': True}):
            with self.assertRaises(ValueError):
                guest.program_pins(**kwargs, view=True)
        self.assertEqual(guest.program_pins(False, view=True)['init'][0], EVIDENCE['programs']['init']['sha256'])

    def test_vfs_underlying_mount_and_two_traversals(self):
        names = ['_open', '_read', '_sys_close', '_statfs64', view.LOOKUP, '_native_union_visflags',
                 '_native_union_identity', '_write', '_fsync', '_unlink', '_rename']
        s = {name: 4*(i+1) for i, name in enumerate(names)}

        def pc(name, mount=0):
            return f' PC={s[name]:016x} X00={mount:016x} X01=0\nX02=0 X03=0\n'

        mounts = [10, 20, 30]
        lookup = pc(view.LOOKUP)
        sample = (pc('_open')+lookup+pc('_read')*2+pc('_sys_close')+pc('_statfs64')+lookup+
                  pc('_native_union_identity', 10)+pc('_native_union_visflags', 30))
        self.assertEqual(view.file_op(sample, s, mounts, 'root', 4, 'R'), 2)
        for bad in (sample.replace(lookup, '', 1), sample.replace(pc('_read'), '', 1), sample+pc('_write'),
                    sample.replace(pc('_native_union_identity', 10), pc('_native_union_identity', 30)),
                    sample.replace(pc('_native_union_visflags', 30), pc('_native_union_visflags', 10))):
            with self.assertRaises(ValueError):
                view.file_op(bad, s, mounts, 'root', 4, 'R')
        with self.assertRaises(ValueError):
            view.file_op(pc('_open'), s, mounts, 'merge', 11, '-')

    def test_full_sentinel_bytes_not_statfs_alone(self):
        boot = bytes(range(16))
        base = guest.trace.bootstrap_receipts(boot, 1)
        tags = {(k, i): bytes([ord(k), i])+b'z'*14 for k, (_, indices) in view.TREE.items() for i in indices}
        samples = []
        for i, (source, _, fs, flags, _) in enumerate(OBS['root']['columns']):
            samples.append(('init_receipt', (0x70, i, 1, 0, 0, 0, 0, 0)))
            row = ((0x71, i, 0, *struct.unpack('<QQ', tags[source, i % 6]), 123, 2, flags)
                   if fs else (0x71, i, 2, 0, 0, 0, 0, 0))
            samples.append(('init_receipt', row))
        beats = [('init_receipt', (64, i, 1, *struct.unpack('<QQ', boot), 0, 0, 0)) for i in range(1, 6)]
        rows = base[:9]+beats[:2]+samples+beats[2:3]+base[9:]+beats[3:4]+samples+beats[4:]
        self.assertEqual(view.receipts(rows, 'root', tags, boot, [1, 5]), {'apfs': 123})
        for index in (0, 1, 2, 4):
            wrong = tags | {('R', index): tags['R', index][:-1]+b'x', ('U', index): b'u'*16}
            with self.subTest(index=index), self.assertRaises(ValueError):
                view.receipts(rows, 'root', wrong, boot, [1, 5])
        for i in range(len(rows)):
            with self.subTest(omit=i), self.assertRaises(ValueError):
                view.receipts(rows[:i]+rows[i+1:], 'root', tags, boot, [1, 5])
