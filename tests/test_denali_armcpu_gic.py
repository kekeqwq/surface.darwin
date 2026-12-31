"""Synthetic CPU and device records plus the published manifest. No physical devices."""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))

import denali_armcpu_gic_verify as v
from r0 import sha


def sample(descriptors=True):
    entries = ['dist.object', 'redist.object']
    sym = dict(zip(entries, (300, 400), strict=True))
    if descriptors:
        sym[v.IO_DESC] = 500
        entries = [v.IO_DESC, entries[0], v.IO_DESC, entries[1]]
    names = [v.MAP_GIC, *entries, *v.NEXT]
    first = names.index('version.load')
    va, obj = 0x1234000, 73
    rows, regs = [], []
    for i, name in enumerate(names):
        vals, lr = [0]*31, 0
        vals[0] = obj
        nested = 0 < i < first+3
        if name == v.IO_DESC:
            j = i-1
            vals[:3] = [*v.VIRTUAL[j:j+2], 3]
            lr = sym[names[i+1]]
        if name.endswith('.object'):
            vals[0] = 3000+i
        if name.endswith('.return'):
            vals[0] = 1
        if name.startswith('version.'):
            vals[0], vals[8], vals[23] = va, (va+0xffe8, 0x3b, 0x30)[i-first], obj
        if name.startswith('ctl.'):
            vals[8], vals[9] = (va if name == 'ctl.load' else 0x50), va
        if name.startswith('typer.'):
            vals[8] = va+4 if name == 'typer.load' else 0x037a0008
        if name == 'spi.write':
            j = i-names.index(name)
            offset = 0x184+j*4
            vals[8:13] = 32*j, 256, offset, 0xffffffff, va+offset
        rows.append(v.base.Row(name, tuple(vals[:4]), 56 if nested else 128, lr, 48 if nested else 80, 0x204))
        regs.append(tuple(vals))
    return rows, regs, v.device_events(first), sym, v.VIRTUAL


class Controller(unittest.TestCase):
    def test_virtual_and_physical_bounds(self):
        for n in range(32):
            with self.subTest(typer=n):
                self.assertEqual(v.layout.disable_words(0xffffffe0 | n), list(range(0x184, 0x184+n*4, 4)))
        for bad in (-1, 1 << 32, False, '31'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                v.layout.disable_words(bad)
        self.assertEqual(len(v.layout.disable_words(0x016b001f)), 31)
        self.assertEqual(v.layout.disable_words(v.TYPER), list(range(0x184, 0x1a4, 4)))

    def test_descriptors_and_plain(self):
        for mode in (True, False):
            obj = sample(mode)
            checked = v.check_io(*obj)
            self.assertEqual(checked['events'], 32)
            self.assertEqual(checked['bsd_entry_row'], len(obj[0])-1)
            self.assertEqual(len(checked['descriptor_requests_base_size_direction']), 2 if mode else 0)
            self.assertLess(checked['map_return_row'], checked['first_store_row'])
            self.assertLess(checked['first_store_row'], checked['first_disable_row'])
            self.assertLess(checked['first_disable_row'], checked['wake_row'])

    def test_absent_added_misplaced_or_changed_transfer(self):
        rows, regs, ev, sym, geom = sample()
        for i, (index, line) in enumerate(ev):
            for j, change in enumerate(([], [(index, line)]*2, [(index-1, line)], [(index+1, line)],
                                        [(index, line.replace('secure 0', 'secure 1'))],
                                        [(index, line.replace('gicv3_', 'gicv3_bad'))])):
                with self.subTest(transfer=i, change=j), self.assertRaises(ValueError):
                    v.check_io(rows, regs, ev[:i]+change+ev[i+1:], sym, geom)
            if i:
                with self.subTest(swap=i), self.assertRaises(ValueError):
                    v.check_io(rows, regs, ev[:i-1]+ev[i-1:i+1][::-1]+ev[i+1:], sym, geom)
        for index in (0, len(rows)-1):
            with self.subTest(outside=index), self.assertRaises(ValueError):
                v.check_io(rows, regs, [(index, ev[0][1]), *ev], sym, geom)

    def test_wrong_registers(self):
        rows, regs, ev, sym, geom = sample()
        for i, row in enumerate(rows):
            fields = []
            if row.name.startswith('version.'):
                fields = [8, 23]
            if row.name.startswith(('ctl.', 'typer.')):
                fields = [8, 9] if row.name in ('ctl.first', 'ctl.second') else [8]
            if row.name == 'spi.write':
                fields = range(8, 13)
            for j in fields:
                changed = list(regs)
                changed[i] = (*regs[i][:j], regs[i][j] ^ 1, *regs[i][j+1:])
                with self.subTest(row=i, register=j), self.assertRaises(ValueError):
                    v.check_io(rows, changed, ev, sym, geom)
            bad = [row._replace(psr=0x3c4), row._replace(name='version.other')]
            if row.name == v.IO_DESC:
                bad += [row._replace(lr=row.lr+4)]
                bad += [row._replace(args=(*row.args[:j], row.args[j] ^ 4, *row.args[j+1:])) for j in range(3)]
            if row.name.endswith(('.return', '.object')):
                bad += [row._replace(args=(0, 0, 0, 0))]
            for j, replacement in enumerate(bad):
                with self.subTest(row=i, mutation=j), self.assertRaises(ValueError):
                    v.check_io([*rows[:i], replacement, *rows[i+1:]], regs, ev, sym, geom)
        with self.assertRaises(ValueError):
            v.check_io(rows, regs, ev, sym, (0x17000000, 0x10000, 0x17080000, 0x300000, 0x40000))

    def test_exclude_firmware_and_reject_unknown_records(self):
        # Fabricate one physical entry row with the same text framing as a QEMU CPU sample.
        fw = ''.join((key+' dummy\n')*count for key, count in (
            ('arm_psci_call', 2), ('gicv3_dist_read', 261), ('gicv3_dist_write', 1035), ('gicv3_redist_read', 132),
            ('gicv3_redist_write', 101), ('gicv3_icc_iar1_read', 924), ('gicv3_icc_eoir_write', 924)))
        registers = [f'X{i:02d}={i:016x}' for i in range(31)]+['SP=0000000000000090']
        lines = [' '.join(registers[:2])]+[' '.join(registers[j:j+3]) for j in range(2, 32, 3)]
        cpu = ' PC=000000004cb97488 '+'\n'.join(lines)+'\nPSTATE=00000000600007c5 -ZC- EL1h  BTYPE=1\n'
        event = v.device_events(0)[0][1]
        rows, _, events, excluded = v.split_log(fw+cpu+event+'\n', {})
        self.assertEqual([r.name for r in rows], ['entry'])
        self.assertEqual(events, [(0, event)])
        self.assertEqual(excluded['gicv3_dist_read'], 261)
        for line in (event, event.replace('dist_read', 'dist_badread')+'\n', 'arm_psci_call extra\n',
                     v.base.IRQ[0]+'\n', 'unexpected\n', ' PC=000000004cb97488\n', 'PSTATE=other\n'):
            with self.subTest(line=line), self.assertRaises(ValueError):
                v.split_log(fw+cpu+line, {})
        with self.assertRaises(ValueError):
            v.split_log(fw+event+'\n'+cpu, {})

    def test_public_replay(self):
        doc = json.loads(v.EVIDENCE.read_bytes())
        self.assertEqual(doc['inputs'], {k: sha(ROOT/k) for k in doc['inputs']})
        self.assertEqual(doc['identical_post_entry_device_log'], v.DEVICE_PIN)
        self.assertFalse(doc['physical_execution'])
        self.assertFalse(doc['static']['field_version_known'])
        self.assertFalse(doc['static']['safe_to_enable_irq_established'])
        self.assertNotIn(doc['static']['version_address_if_mapped'], doc['static']['prior_survey_addresses'])
        self.assertEqual(doc['static']['if_version_and_both_ctl_waits_pass']['disable_words'], 31)
        logs = set()
        for key, group in doc['runs'].items():
            self.assertEqual(set(group), set(v.CASES))
            for item in group.values():
                r = item['expanded_filter_indices']
                self.assertEqual(r['events'], 32)
                self.assertEqual(r['bsd_entry_row'], item['rows']-1)
                self.assertEqual(item['original_filter_indices']['gic_returns'], [1, 1, 1])
                self.assertEqual(len(r['descriptor_requests_base_size_direction']), 2 if key == 'with_descriptors' else 0)
                logs.add(item['files']['cpu.log'])
        self.assertEqual(len(logs), 4)


if __name__ == '__main__':
    unittest.main()

