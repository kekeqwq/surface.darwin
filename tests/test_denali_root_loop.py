"""Offline reboot boundary, console and manual-menu regression tests. Never discover or open physical media."""
import json
import struct
import sys
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))

import denali_root_loop_bundle as bundle
import denali_root_loop_pixels as pixel
import denali_root_loop_verify as audit
import denali_root_loop_wide_verify as check
from denali_root_loop_bundle import tcg
from r0 import sha

GRAPHICS = check.WORK/check.PINS['graphics'][0]
TEXT = check.WORK/check.PINS['text'][0]


def cpu(d, wide=False):
    syms = json.loads((d/'run.json').read_bytes())['symbols']
    raw = (d/'cpu.log').read_text()
    rows, irq = tcg.old.records(raw, syms | ({'entry': check.wide.wide.PHYSICAL} if wide else {}))
    if irq:
        raise ValueError('IRQ in immutable fixture')
    return raw, rows, syms


class Evidence(unittest.TestCase):
    def test_distinct_guests(self):
        self.assertEqual(sha(audit.EVIDENCE), bundle.CONTROL)
        self.assertEqual(sha(check.EVIDENCE), bundle.WIDE)
        a, b = [json.loads(p.read_bytes()) for p in (audit.EVIDENCE, check.EVIDENCE)]
        self.assertFalse(a['surface_tested'] or b['field_execution'])
        self.assertEqual(len({a['field_early']['image'], a['narrow']['image'], b['image']}), 3)
        self.assertEqual(a['narrow']['gate'], a['narrow_post_paths']['gate'])
        gate = a['narrow']['gate']
        self.assertEqual(gate['steps'], list(pixel.ORDER))
        self.assertTrue(all(gate[k] for k in ('s137_return', 's138_return', 'matching_entered')))
        self.assertFalse(gate['s140_return'])
        loop = gate['work_loop']
        self.assertEqual(loop['kernel_thread_start_return'], 0)
        self.assertEqual(loop['init_return'], 1)
        self.assertTrue(loop['same_non_null_workloop'])
        self.assertFalse(any(loop[k] for k in ('thread_main_seen', 'root_registration_seen', 'armcpu_seen', 'bsd_seen')))
        self.assertFalse(a['narrow_post_paths']['post_paths']['post_tests_run'])
        self.assertEqual(a['twice_each_el1_control_cases'], {'counts': 15, 'root_loop': 31})
        for mode in ('text', 'graphics'):
            self.assertEqual(b[mode]['terminal']['compared'], 121856)
            self.assertEqual(b[mode]['terminal']['unexplained'], 0)
            self.assertEqual(b[mode]['terminal']['changed'], 6736 if mode == 'text' else 0)
            self.assertEqual([r['words'][2] for r in b[mode]['frames'][-3:]], ['ff89bb94', 'ff8aeec7', 'ff8c4461'])
            self.assertEqual([r['green_136_to_137'] for r in b[mode]['frames'][-3:]], [2, 2, 2])

    def test_packet_and_bit_damage(self):
        for step, last in ((137, 0xff89bb94), (138, 0xff8aeec7), (139, 0xff8bddf6), (140, 0xff8c4461)):
            words = [0xd2bb0201, 0, last]
            self.assertEqual(pixel.packet(words)['step'], step)
            for bit in range(96):
                bad = list(words)
                bad[bit//32] ^= 1 << (bit % 32)
                with self.subTest(step=step, bit=bit), self.assertRaises(ValueError):
                    pixel.packet(bad)

    def test_slot_edges(self):
        early = set(pixel.tile(49))
        late = set(pixel.tile(136)) | set(pixel.tile(137))
        self.assertTrue(late < early and all(608 <= pos % 2880 < 640 for pos in late))
        self.assertEqual(len(late), 1024)
        self.assertEqual(len(pixel.pristine()), 40960)
        self.assertEqual(len(set(pixel.SAMPLES)), 279)
        self.assertFalse(set(pixel.tile(138)) & (early | late))
        self.assertTrue(set(pixel.tile(140)) < set(pixel.tile(138)))
        self.assertEqual(len(pixel.tile(138)), 32*96)
        self.assertEqual(len(pixel.tile(140)), 32*32)
        for i in (136, 137):
            self.assertEqual(list(pixel.tile(i).values()).count(pixel.GREEN), 12*32)
            self.assertEqual(list(pixel.tile(i).values()).count(pixel.BLACK), 4*32)


@unittest.skipUnless((GRAPHICS/'cpu.log').is_file(), 'private guest captures')
class Screen(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _, cls.rows, cls.syms = cpu(GRAPHICS, True)
        cls.raw = (GRAPHICS/'banks.bin').read_bytes()
        cls.values = [struct.unpack_from('<I', cls.raw, (y*2880+x)*4)[0] for x, y in pixel.SAMPLES]

    def test_every_center(self):
        self.assertEqual(pixel.centers(self.values)['step'], 140)
        for i, val in enumerate(self.values):
            bad = list(self.values)
            bad[i] = pixel.ZERO if val == pixel.ONE else pixel.ONE
            with self.subTest(i=i), self.assertRaises(ValueError):
                pixel.centers(bad)

    def test_frame_integrity(self):
        self.assertEqual(pixel.terminal(self.raw, self.values)['unchanged'], 118784 + 96*32)
        for x, y in ((0, 16), (16, 32), (40, 44), (55, 60), (80, 50), (111, 63), (128, 1), (2771, 22), (2841, 15), (607, 63), (608, 32), (620, 33), (624, 34),
                     (639, 63), (640, 38), (799, 44), (2048, 63)):
            raw = bytearray(self.raw)
            raw[(2880*y+x)*4] ^= 1
            with self.subTest(x=x, y=y), self.assertRaises(ValueError):
                pixel.terminal(raw, self.values)
        with self.assertRaises(ValueError):
            pixel.terminal((TEXT/'banks.bin').read_bytes(), self.values)

    def test_sample_counter_order_and_duplicate(self):
        i = next(i for i, r in enumerate(self.rows) if r.name == check.RGB and r.w0 == (47 << 8 | 83))
        data, last = check.frames(self.rows, self.syms, None)
        self.assertEqual((len(data), last), (18, self.values))
        for replacement in ([], self.rows[i:i+1]*2, [self.rows[i+1]], [self.rows[i]._replace(psr=0x204)]):
            with self.assertRaises(ValueError):
                check.frames(self.rows[:i]+replacement+self.rows[i+1:], self.syms, None)

    def test_width_specific_return(self):
        _, prior, syms = cpu(audit.FIRST)
        check.projection(self.rows, self.syms, prior, syms)
        for rows, ref in ((list(self.rows), prior), (self.rows, list(prior))):
            target = ref if rows is self.rows else rows
            i = next(i for i, r in enumerate(target) if r.name == 'draw.return')
            target[i] = target[i]._replace(args=(1-target[i].w0, *target[i].args[1:]))
            with self.assertRaises(ValueError):
                check.projection(rows, self.syms, ref, syms)


@unittest.skipUnless((audit.FIRST/'cpu.log').is_file(), 'private guest captures')
class Stop(unittest.TestCase):
    def test_wrong_continuation_and_frame(self):
        _, rows, syms = cpu(audit.FIRST)
        ref = audit.reference_rows()
        self.assertTrue(audit.checkpoints(rows, syms, ref)['s138_return'])
        for name in ('s49.return', 'post.return', 's136.return', 'zalloc.return', 's137.return', 's138.return', 'thread.return',
                     'init.return', 'loop.return', tcg.STOP):
            i = next(i for i, r in enumerate(rows) if r.name == name)
            for replacement in (rows[i]._replace(name='pe.return'), rows[i]._replace(sp=rows[i].sp+16)):
                with self.subTest(key=name), self.assertRaises(ValueError):
                    audit.checkpoints(rows[:i]+[replacement]+rows[i+1:], syms, ref)

    def test_root_dispatch_and_return_corruption(self):
        _, rows, syms = cpu(audit.FIRST)
        self.assertTrue(audit.loop(rows, syms)['same_non_null_workloop'])
        for i, item in ((159, rows[159]._replace(args=rows[571].args)),
                        (159, rows[159]._replace(lr=rows[163].lr)),
                        (571, rows[571]._replace(args=rows[159].args)),
                        (579, rows[579]._replace(lr=syms['pe.return'])),
                        (580, rows[580]._replace(args=(0, *rows[580].args[1:]))),
                        (581, rows[581]._replace(args=(1, *rows[581].args[1:]))),
                        (584, rows[584]._replace(args=(0, *rows[584].args[1:]))),
                        (585, rows[585]._replace(args=(0, *rows[585].args[1:]))),
                        (586, rows[586]._replace(args=(139, *rows[586].args[1:])))):
            with self.subTest(i=i), self.assertRaises(ValueError):
                audit.loop(rows[:i]+[item]+rows[i+1:], syms)
        for name in (*tcg.FORBIDDEN, tcg.MAIN, 'pe.return', 'root.return', 'factory.null'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                audit.loop(rows[:586]+[rows[586]._replace(name=name)]+rows[587:], syms)

    def test_reject_enabled_post_or_early_park(self):
        src, rows, syms = cpu(audit.SECOND)
        self.assertTrue(audit.extra(src, rows, syms)['disabled_paths'])
        for name in ('run.enabled', 'run.call', 'restore.failed', 'refused.wfe'):
            bad = rows[:595]+[rows[595]._replace(name=name)]+rows[596:]
            with self.subTest(site=name), self.assertRaises(ValueError):
                audit.extra(src, bad, syms)
        with self.assertRaises(ValueError):
            audit.extra(src, rows[:595], syms)


@unittest.skipUnless((bundle.archive.WORK/'overlay'/bundle.usb.ACTIVE).is_file(), 'local previous menu')
class Menu(unittest.TestCase):
    def test_entry_rotation(self):
        linked = bundle.linked
        self.assertEqual(linked.FIRST-linked.prior.FIRST, 4096)
        self.assertEqual(linked.ENTRY-bundle.gate.OLD_ENTRY, 4096)
        self.assertNotIn(hex(bundle.gate.OLD_ENTRY), bundle.gate.gate())
        source, first, bodies = bundle.source()
        self.assertEqual(len(bodies), 67)
        self.assertEqual(len(first), 1644)
        self.assertEqual(source.count('0x4b94488'), 3)
        self.assertNotIn('0x4b93488', source)
        self.assertNotIn('0x4b9b5d8', source)
        self.assertIn('0x4b9c5d8', source)
        self.assertEqual(source.count('->ExitBootServices'), 1)
        with self.assertRaises(ValueError):
            bundle.gate.relocate(source)

    def test_manual_delta(self):
        old = tomllib.loads(bundle.previous.menu())
        old['driver'][0]['path'] = 'Payloads/RootLoop.efi'
        old['entry'][0].update(id='root-loop', title=bundle.TITLE, path='Payloads/root-loop.macho')
        new = tomllib.loads(bundle.menu())
        self.assertEqual(new, old)
        self.assertEqual(new['entry'][0]['args'], 'window-auto=0')
        self.assertEqual(new['boot'], {'timeout': -1, 'default': 'cpu-features'})
        self.assertFalse(new['kits']['autoload'])
        self.assertEqual(bundle.SWITCH.prior_count, 150)
        self.assertNotIn(bundle.SWITCH.backup, bundle.FILES)


if __name__ == '__main__':
    unittest.main()
