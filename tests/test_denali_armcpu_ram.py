"""RAM-only ArmCpu exercise. Fabricated counterexamples, without a device or an emulator."""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))

import denali_armcpu_ram_verify as v
from r0 import sha


class RamReport(unittest.TestCase):
    def test_public_results(self):
        data = json.loads(v.EVIDENCE.read_bytes())
        self.assertEqual(data['inputs'], {k: sha(ROOT/k) for k in data['inputs']})
        self.assertEqual(data['prior'], sha(v.t.previous.EVIDENCE))
        self.assertEqual(data['dist_sha256'], v.t.layout.DIST_SHA)
        self.assertFalse(data['board_run'])
        self.assertFalse(data['device_mmio_observed'])
        self.assertEqual(data['rows_each'], 3096)
        self.assertEqual(data['all_ram_bytes_checked_per_run'], 737280)
        for name, result in data['captures'].items():
            self.assertEqual(result['run.json'], v.PINS[name])
            self.assertEqual(result['frame.raw'], v.t.layout.digest(v.image()))
        r = data['per_run']
        self.assertEqual([r[k] for k in ('version_inputs', 'branch_equal', 'branch_not_equal')], [512, 32, 480])
        self.assertEqual([r[k] for k in ('distributor_calls', 'successful', 'disable_stores')], [38, 37, 597])
        self.assertEqual([x['disable_stores'] for x in r['lanes'][5:-1]], list(range(32)))
        self.assertEqual(r['lanes'][0]['disable_stores'], 8)
        self.assertEqual(r['lanes'][1], {'input_ctl': '0xd0', 'typer': '0x16b001f', 'ctl_stores': ['0xd0', '0xd0'],
                                         'return': 1, 'disable_stores': 31, 'last_offset': '0x1fc'})
        self.assertEqual(r['lanes'][-1], {'input_ctl': '0x80000003', 'typer': '0x16b001f',
                                          'ctl_stores': ['0x80000000'], 'return': 0, 'disable_stores': 0,
                                          'first_wait_timeout': True})

    def test_no_unexpected_word_in_ram(self):
        raw = v.image()
        self.assertEqual(v.t.initial()[0x4d8:0x4e0], v.RAM.to_bytes(8, 'little'))
        for n in range(32):
            base = 4096*(n+5)
            self.assertEqual(raw[base+0x180:base+0x204], b'\xa5'*4+b'\xff'*4*n+b'\xa5'*4*(32-n))
        self.assertEqual(raw[-1], 0xa5)
        self.assertEqual(raw[v.DONE:v.DONE+4], b'1k\0\0')


@unittest.skipUnless(all((v.LEDGER/d/'qemu.log').is_file() for d in v.PINS), 'private CPU logs')
class Replay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.log, cls.other = [(v.LEDGER/d/'qemu.log').read_text() for d in v.PINS]
        cls.first, cls.repeat = (list(v.parse(text)) for text in (cls.log, cls.other))
        cls.snapshot = (v.LEDGER/'first/frame.raw').read_bytes()

    def test_literal_replay(self):
        public = json.loads(v.EVIDENCE.read_bytes())
        for rows in (self.first, self.repeat):
            self.assertEqual(v.check(rows, self.snapshot), public['per_run'])
        self.assertEqual(v.compare(self.first, self.repeat), public['comparison'])

    def test_first_and_last_bytes_and_guards(self):
        for j in (0, 1, 36, 37):
            for offset in (0, 4, 0x180, 0x184, 0x1fc, 0x200, 0x300, 0x4d8, 4095):
                raw = bytearray(self.snapshot)
                raw[j*4096+offset] ^= 1
                with self.subTest(lane=j, offset=offset), self.assertRaisesRegex(ValueError, 'readback'):
                    v.check(self.first, raw)
        for pos in (v.VERSIONS+4, v.VERSIONS+511*8+4, v.PANEL+0xffe8, v.DONE, len(self.snapshot)-1):
            raw = bytearray(self.snapshot)
            raw[pos] ^= 1
            with self.subTest(offset=pos), self.assertRaisesRegex(ValueError, 'readback'):
                v.check(self.first, raw)

    def test_register_rejections(self):
        for pc, reg in [(v.TEST+0x14, 8), (v.TEST+8, 8), (v.TEST+12, 8), (v.FUNC+0x38, 9),
                        (v.FUNC+0x60, 8), (v.FUNC+0xe0, 0), *((v.FUNC+0x88, r) for r in range(8, 13))]:
            idx = next(i for i, r in enumerate(self.first) if r[0] == pc)
            _, x, psr = self.first[idx]
            changed = self.first.copy()
            changed[idx] = pc, (*x[:reg], x[reg] ^ 1, *x[reg+1:]), psr
            with self.subTest(pc=pc, register=reg), self.assertRaises(ValueError):
                v.check(changed, self.snapshot)
        for pc, reg in [(v.FUNC+0x28, 11), (v.FUNC+0x4c, 10), (v.FUNC+0x88, 10), (v.FUNC+0xdc, 14)]:
            idx = next(i for i, r in enumerate(self.repeat) if r[0] == pc)
            _, x, psr = self.repeat[idx]
            changed = self.repeat.copy()
            changed[idx] = pc, (*x[:reg], x[reg] ^ 1, *x[reg+1:]), psr
            with self.subTest(pc=pc, shifted=reg), self.assertRaises(ValueError):
                v.compare(self.first, changed)

    def test_trace_integrity(self):
        for bad in (self.log[:-1], self.log+'gicv3_dist_write unexpected\n',
                    self.log.replace('EL1h', 'EL1t', 1), self.log.replace('X19=', 'X18=', 1)):
            with self.assertRaises(ValueError):
                list(v.parse(bad))
        with self.assertRaises(ValueError):
            v.check(self.first[:-1], self.snapshot)
        with self.assertRaises(ValueError):
            v.check(self.first+[self.first[-1]], self.snapshot)


if __name__ == '__main__':
    unittest.main()
