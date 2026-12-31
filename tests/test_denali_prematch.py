"""Offline reboot boundary, console and manual-menu regression tests. Never discover or open physical media."""
import json
import struct
import sys
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))

import denali_prematch_bundle as bundle
import denali_prematch_pixels as pixel
import denali_prematch_verify as audit
import denali_prematch_wide_verify as check
from denali_prematch_bundle import tcg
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
        self.assertTrue(all(gate[k] for k in ('s049_return', 's136_return', 'pe_entered', 'zalloc_return')))
        self.assertFalse(any(gate[k] for k in ('s137_return', 'pe_return', 'matching_observed')))
        self.assertFalse(a['narrow_post_paths']['post_paths']['post_tests_run'])
        self.assertEqual(a['twice_each_el1_control_cases'], {'counts': 15, 'prematch': 23})
        for mode in ('text', 'graphics'):
            self.assertEqual(b[mode]['terminal']['compared'], 118784)
            self.assertEqual(b[mode]['terminal']['unexplained'], 0)
            self.assertEqual(b[mode]['terminal']['changed'], 6736 if mode == 'text' else 0)
            self.assertEqual([r['words'][2] for r in b[mode]['frames'][-3:]], ['ff312c30', 'ff8888a5', 'ff89bb94'])
            self.assertEqual([r['green_136_to_137'] for r in b[mode]['frames'][-3:]], [0, 1, 2])

    def test_packet_and_bit_damage(self):
        for step, last in ((49, 0xff312c30), (136, 0xff8888a5), (137, 0xff89bb94)):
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
        self.assertEqual(len(pixel.pristine()), 37888)
        self.assertEqual(len(set(pixel.SAMPLES)), 273)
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
        self.assertEqual(pixel.centers(self.values)['step'], 137)
        for i, val in enumerate(self.values):
            bad = list(self.values)
            bad[i] = pixel.ZERO if val == pixel.ONE else pixel.ONE
            with self.subTest(i=i), self.assertRaises(ValueError):
                pixel.centers(bad)

    def test_frame_integrity(self):
        self.assertEqual(pixel.terminal(self.raw, self.values)['unchanged'], 118784)
        for x, y in ((0, 16), (128, 1), (2771, 22), (2841, 15), (607, 63), (608, 32), (620, 33), (624, 34),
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
        self.assertEqual((len(data), last), (16, self.values))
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
        self.assertTrue(audit.checkpoints(rows, syms, ref)['zalloc_return'])
        for name in ('s49.return', 'post.return', 's136.return', 'zalloc.return', tcg.STOP):
            i = next(i for i, r in enumerate(rows) if r.name == name)
            for replacement in (rows[i]._replace(name='pe.return'), rows[i]._replace(sp=rows[i].sp+16)):
                with self.subTest(key=name), self.assertRaises(ValueError):
                    audit.checkpoints(rows[:i]+[replacement]+rows[i+1:], syms, ref)

    def test_reject_enabled_post_or_early_park(self):
        src, rows, syms = cpu(audit.SECOND)
        self.assertTrue(audit.extra(src, rows, syms)['disabled_paths'])
        for name in ('run.enabled', 'run.call', 'restore.failed', 'refused.wfe'):
            bad = rows[:560]+[rows[560]._replace(name=name)]+rows[561:]
            with self.subTest(site=name), self.assertRaises(ValueError):
                audit.extra(src, bad, syms)
        with self.assertRaises(ValueError):
            audit.extra(src, rows[:560], syms)


@unittest.skipUnless((bundle.archive.WORK/'overlay'/bundle.usb.ACTIVE).is_file(), 'local previous menu')
class Menu(unittest.TestCase):
    def test_manual_delta(self):
        old = tomllib.loads(bundle.previous.menu())
        old['driver'][0]['path'] = 'Payloads/PreMatch.efi'
        old['entry'][0].update(id='pre-match', title=bundle.TITLE, path='Payloads/pre-match.macho')
        new = tomllib.loads(bundle.menu())
        self.assertEqual(new, old)
        self.assertEqual(new['entry'][0]['args'], 'window-auto=0')
        self.assertEqual(new['boot'], {'timeout': -1, 'default': 'cpu-features'})
        self.assertFalse(new['kits']['autoload'])
        self.assertEqual(bundle.SWITCH.prior_count, 141)
        self.assertNotIn(bundle.SWITCH.backup, bundle.FILES)


if __name__ == '__main__':
    unittest.main()
