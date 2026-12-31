"""Public receipts, synthetic pixels and register records only. Never stage a guest or inspect media."""
import binascii
import hashlib
import json
import struct
import sys
import tempfile
import unittest
import zlib
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import denali_interval_console as console
import denali_interval_pixels as px
import denali_interval_stream as stream
import denali_interval_wide_evidence as proofs
import denali_interval_wide_tcg as t
from denali_matching_tcg import Row
from denali_method_live import font
from r0 import sha

DOC = json.loads((ROOT/'evidence/denali-interval-wide-tcg.json').read_bytes())
STEPS = (46, 47, 48, *range(126, 136), 49)
ALIAS = 0x3e800000


def centers(step):
    letters = {v: k for k, v in font().items()}
    colors = [px.WHITE if line & bit else px.BLACK for ch in f'S{step:03d}' for line in letters[ch]
              for bit in (16, 8, 4, 2, 1)]
    first, result, header = 0xd2bb0201, 0, 0xff00 | step
    last = header << 16 | binascii.crc_hqx(struct.pack('<IIH', first, result, header), 65535)
    bits = [px.ONE if word & 1 << i else px.ZERO for word in (first, result, last) for i in range(32)]
    white = 8 if step == 49 else min(step, 48)-41
    green = 10 if step == 49 else max(0, step-125)
    return [*colors, px.GREEN, *bits, px.PURPLE, *([px.GREEN]*4), *([px.WHITE]*white), *([0xb0c0f]*(8-white)),
            *([px.GREEN]*green), *([0]*(10-green)), *([px.CYAN]*8), px.BLACK, px.BLACK]


def terminal():
    colors = centers(49)
    values = [0]*(2880*64)
    for y in range(32):
        top = y*2880
        low = top+32*2880
        for x in range(96):
            values[top+x] = (colors[x//24*35+(y-2)//4*5+x % 24//4] if x % 24 < 20 and 2 <= y < 30 else px.BLACK)
        values[top+128:top+2880] = [px.BLACK]*2752
        if 4 <= y < 28:
            slots = [0, *(1+n+n//8+n//32 for n in range(96)), 110]
            for index, slot in enumerate(slots):
                start = top+128+slot*24
                values[start:start+20] = [colors[140+index]]*20
            for start in range(top+2800, top+2880, 20):
                values[start:start+16] = [px.GREEN]*16
        values[low+128:low+640] = ([px.WHITE]*32+[0]*32)*8
        values[low+640:low+800] = ([px.GREEN]*12+[px.BLACK]*4)*10
        values[low+2048:low+2560] = ([px.CYAN]*32+[0]*32)*8
    return bytearray(struct.pack('<184320I', *values)), colors


def row(name, *args, psr=0x3c4, lr=0, frame=0):
    return Row(name, (*args, *([0]*(4-len(args)))), 100-frame, lr, 80-frame, psr)


def trace():
    events = []
    syms = {t.VM: 0x1000, t.READ: 0x2000, 'draw.return': 0x3000}
    for step in STEPS:
        colors = centers(step)
        events.extend((row(t.MARK, step, psr=0x204), row(t.VM, 0x4000, step, lr=0x3000),
                       row(t.REPORT, 50 if step > 100 else step, 7, 0 if step in (134, 135, 49) else 7, 180, lr=0x16c0),
                       row(t.DRAW, ALIAS, 0, step, px.WHITE, lr=0x13a8, frame=4),
                       row(t.WIRE, ALIAS, step, 15, lr=0x151c, frame=4), row(t.READ, ALIAS, step, lr=0x1530, frame=4)))
        for n in range(90):
            events.append(row(t.RGB, step*256+n, *colors[3*n:3*n+3], lr=0x2098, frame=8))
        events.append(row('draw.return', 1))
    return events, syms


class Wide(unittest.TestCase):
    def test_both_controls(self):
        self.assertEqual(proofs.PREVIOUS_PIN, sha(proofs.PREVIOUS))
        self.assertEqual(DOC['prior_evidence_sha256'], proofs.PREVIOUS_PIN)
        self.assertEqual(DOC['tools_sha256'], {p: sha(ROOT/p) for p in proofs.TOOLS})
        self.assertEqual(DOC['map_sha256'], list(t.MAPS.values()))
        self.assertEqual(DOC['replaced_objects_sha256'], t.OBJECTS)
        self.assertEqual(DOC['source_sha256'], {p.name: h for p, h in t.SOURCE_PINS.items()})
        self.assertEqual((DOC['entry_va'], DOC['logical_geometry']), (hex(t.wide.ENTRY), [2880, 64, 11520]))
        shared = DOC['common']
        self.assertEqual(shared['reference'], t.release.WINDOW_PIN)
        self.assertEqual(shared['gop'], [800, 600, 3200])
        self.assertEqual(shared['logical_aperture_size'], 180*4096)
        self.assertEqual(int(shared['logical_aperture_pa'], 16), t.SCREEN.FB+180*4096)
        self.assertLess(t.wide.START+t.wide.SIZE, t.SCREEN.FB+t.SCREEN.SIZE)
        self.assertTrue(shared['lock_return_pc_seen'])
        self.assertFalse(shared['s049_return_pc_seen'] or shared['irq_or_psci_seen'])
        self.assertEqual(shared['image'], t.IMAGE)
        self.assertNotIn(shared['image'], (t.layout.WIN_IMAGE, t.layout.pins.IMAGE))
        self.assertEqual(int(shared['entry_pa'], 16), t.span.ENTRY+4096)
        self.assertEqual(DOC['pilot']['capture'], proofs.PILOT_LOGS)
        self.assertFalse(DOC['pilot']['accepted'] or DOC['pilot']['complete_display'])
        self.assertEqual(len(DOC['incomplete_text_captures']), 2)
        self.assertFalse(any(r['accepted'] or r['complete_frame'] for r in DOC['incomplete_text_captures']))
        for mode, work in (('graphics', proofs.GRAPHICS), ('text', proofs.TEXT)):
            result = shared | DOC[mode]['result']
            digest = hashlib.sha256((json.dumps(result, indent=2, sort_keys=True)+'\n').encode()).hexdigest()
            self.assertEqual(digest, DOC[mode]['verified_sha256'])
            self.assertEqual(digest, proofs.PINS[work])
            self.assertEqual(result['complete_display'], mode == 'graphics')
            self.assertEqual(result['initialize_screen'], [1 if mode == 'graphics' else 2, 4])
            self.assertEqual(result['normalized_efi'][t.CONFIG], t.span.digest(t.c2.CONFIG.format(args=t.command_line(mode)).encode()))
            self.assertEqual(result['normalized_efi'][t.tcg.KEY+'.trustcache'], t.layout.STOCK)
        self.assertFalse(any(DOC[k] for k in ('surface_executed', 'usb_staged', 'internal_media_modified',
                                               'install_ready', 'erase_authorized')))
        g, x = (DOC[k]['result'] for k in ('graphics', 'text'))
        self.assertEqual((g['terminal_pixels'], x['terminal_pixels']), (118784, 94208))
        self.assertEqual(len({r['qemu_pid'] for r in (g, x, DOC['pilot'])}), 3)
        self.assertEqual(x['capture']['banks.bin'], DOC['pilot']['capture']['banks.bin'])
        self.assertNotEqual(g['capture']['banks.bin'], x['capture']['banks.bin'])
        h = x['console_trace']
        self.assertEqual(h['paint_calls'], x['filtered_records']-g['filtered_records'])
        self.assertEqual(h['paint_calls'], sum(n for _, n in h['paint_calls_after_mark']))
        self.assertEqual(sum(n for _, n in h['writes_after_mark']), 38245)
        self.assertEqual(sum(h['changed_per_slot']), 5106)
        self.assertEqual((h['distinct_written_pixels'], h['unexplained_pixels']), (8152, 0))
        self.assertEqual(g['old_centers_bgrx'], ['0xffffffff']*4+['0xff00ffff']*8)
        self.assertEqual(x['old_centers_bgrx'].count('0xff00ffff'), 4)
        with self.assertRaises(ValueError):
            t.command_line('other')

    def test_each_center_and_chronology(self):
        self.assertEqual(len(set(px.POINTS)), 270)
        self.assertTrue(all(0 <= x < 2880 and 0 <= y < 64 for x, y in px.POINTS))
        for step, frame in zip(STEPS, DOC['common']['frames'], strict=True):
            data = centers(step)
            self.assertEqual(px.centers(data) | {'query': frame['query']}, frame)
            self.assertEqual(frame['s049'], step == 49)
            self.assertEqual(frame['query'], [50 if step > 100 else step, 7, 0 if step in (134, 135, 49) else 7, 180])
        base = centers(135)
        self.assertEqual(px.centers(base)['green'], 10)
        self.assertEqual(base[249], 0xb0c0f)
        for i, val in enumerate(base):
            wrong = base.copy()
            wrong[i] = (px.ONE if val == px.ZERO else px.ZERO) if 141 <= i <= 236 else val ^ 1
            with self.subTest(index=i), self.assertRaises(ValueError):
                px.centers(wrong)
        for val in (0, px.BLACK, px.WHITE):
            bad = base.copy()
            bad[249] = val
            with self.assertRaises(ValueError):
                px.centers(bad)

    def test_frame_and_guards(self):
        raw, data = terminal()
        self.assertEqual(px.terminal(raw, data), 118784)
        with self.assertRaises(ValueError):
            px.terminal(raw, data, overlap=True)
        with self.assertRaises(ValueError):
            px.terminal(raw[:-4], data)
        for x, y in ((23, 3), (140, 3), (2778, 16), (2801, 30), (2879, 31), (129, 33), (383, 63),
                     (607, 32), (639, 63), (652, 45), (799, 63), (2048, 35), (2559, 63)):
            changed = raw.copy()
            changed[(y*2880+x)*4] ^= 1
            with self.subTest(x=x, y=y), self.assertRaises(ValueError):
                px.terminal(changed, data)
        for i in (242, 260):
            x, y = px.POINTS[i]
            data[i] = 0
            struct.pack_into('<I', raw, (y*2880+x)*4, 0)
        self.assertEqual(px.terminal(raw, data, overlap=True), 94208)
        self.assertEqual(sum(map(len, px.mismatch(raw))), 2)
        with self.assertRaises(ValueError):
            px.terminal(raw, data)
        with self.assertRaises(ValueError):
            console.History(bytes(4096)).check(raw)

    def test_trace_and_call_frames(self):
        rows, symbols = trace()
        frames, last = t.samples(rows, symbols)
        self.assertEqual(frames, DOC['common']['frames'])
        self.assertEqual(last, centers(49))
        for i, changes in ((0, {'psr': 0x3c4}), (1, {'lr': 0x3004}), (2, {'args': (46, 7, 7, 50)}),
                           (3, {'args': (ALIAS, 800, 0, 46)}), (4, {'fp': 0}), (5, {'lr': 0x152c}),
                           (6, {'args': rows[7].args}), (7, {'sp': 0}), (9, {'psr': 0x204}), (12, {'lr': 0}),
                           (96, {'args': (0, 0, 0, 0)}), (97*11+2, {'args': (50, 7, 7, 180)}),
                           (-1, {'fp': 0}), (-1, {'name': 's49.return'})):
            modified = rows.copy()
            modified[i] = rows[i]._replace(**changes)
            with self.subTest(i=i, change=changes), self.assertRaises(ValueError):
                t.samples(modified, symbols)
        for partial in (rows[1:], rows[:-1], rows+[rows[6]]):
            with self.assertRaises(ValueError):
                t.samples(partial, symbols)

    def test_only_one_slide(self):
        self.assertEqual(t.slide_bounds(), (0x200000, 0x40200000))
        top = t.span.VA+0x8878000
        for n in (0x200000, 0xa000000, 0x16e00000, 0x3f000000, 0x40200000, 0, 0x201000, 0x40400000):
            r = row(t.old.PROTECT, top+n, 0x2000000, n, 1, lr=t.span.VA+0x4b8c430)
            if n in (0, 0x201000, 0x40400000):
                with self.assertRaises(ValueError):
                    t.slide(r, narrow=False)
                continue
            t.slide(r, narrow=False)
            for bad in [r._replace(lr=r.lr-4), r._replace(psr=0x204), r._replace(name=t.VM),
                        *(r._replace(args=tuple(x ^ (i == j) for j, x in enumerate(r.args))) for i in range(4))]:
                with self.subTest(n=n, bad=bad), self.assertRaises(ValueError):
                    t.slide(bad, narrow=False)
            with self.assertRaises(ValueError):
                t.slide(r, narrow=True)
        attrs = ' PC=0000000000001234 X04=0000000000000000 X05=0000000000000001 X06=0000000000000003\n'
        const = attrs.replace('0000 X05=', '0002 X05=').replace('003\n', '001\n')
        self.assertEqual(len(t.attributes(attrs*23+const*3, 0x1234)), 26)
        for bad in (attrs*26, attrs*23+const*2, attrs*23+const*3+attrs, attrs*22+const*4):
            with self.assertRaises(ValueError):
                t.attributes(bad, 0x1234)

    def test_projection_rejects_other_deltas(self):
        wide = [row('test')]*517
        for i in [*range(21), 33, 34, 471, 473, 496]:
            wide[i] = row(t.old.PROTECT, 0, 0, 0, 1, lr=0x1000+i*4)
        wide[32], wide[35] = row(t.VM, 123, 2), row(t.VM, 123, 3)
        wide[33] = row(t.old.PROTECT, t.span.VA+0x8804000, 0x74000, 0, 1, lr=0x2000)
        narrow = wide.copy()
        top = t.span.VA+0x8878000
        for group, link, offset in ((wide, 0x4b8c430, 0xa000000), (narrow, 0x4b8bb44, 0x16e00000)):
            group[34] = row(t.old.PROTECT, top+offset, 0x2000000, offset, 1, lr=t.span.VA+link)
        delta = 0x4b8c430-0x4b8bb44
        narrow = [r._replace(lr=r.lr-delta) if r.name == t.old.PROTECT and i != 34 else r for i, r in enumerate(narrow)]
        args = (narrow, {'_arm_vm_init': 0x1000+delta}, {'_arm_vm_init': 0x1000})
        t.projection(wide, *args)
        for i, r in enumerate(wide):
            if r.name == t.old.PROTECT:
                for j in range(4):
                    changed = wide.copy()
                    changed[i] = r._replace(args=tuple(x ^ (k == j) for k, x in enumerate(r.args)))
                    with self.subTest(i=i, arg=j), self.assertRaises(ValueError):
                        t.projection(changed, *args)


class Console(unittest.TestCase):
    def test_bounded_stream(self):
        body = b'prefix'+(b' PC=12345\n'*4000)
        packed = zlib.compress(body)
        self.assertEqual(b''.join(stream.unpack(bytes([b]) for b in packed)), body)
        with tempfile.TemporaryDirectory() as name:
            f = Path(name)/'input'
            f.write_bytes(packed)
            with patch.object(stream, 'CHUNK', 7):
                self.assertEqual(b' PC='.join(stream.blocks(f)), body)
        for chunks in ([], [packed[:-1]], [packed+b'x'], [packed+packed], [packed, packed], [b'damaged']):
            with self.assertRaises(ValueError):
                list(stream.unpack(chunks))
        for k in ('MAX_STREAM', 'MAX_FILE'):
            with patch.object(stream, k, 32), self.assertRaises(ValueError):
                list(stream.unpack([packed]))

    def test_differential_paint(self):
        cells = console.positions()
        self.assertEqual((len(cells), sum(map(len, cells.values()))), (792, 24576))
        x, y = next(k for k, v in cells.items() if v[0][0] == 42)
        table = bytearray(4096)
        table[65*16:66*16] = bytes([255])*16
        h = console.History(table)
        h.boundary(t.MARK, 42)
        h.boundary('draw.return', 1)
        h.boundary(t.MARK, 107)
        h.boundary('draw.return', 1)
        fields = [x, y, 65, 0, 32, 0]+[0]*24+[t.span.VA+console.SCROLL, 0]
        body = ''.join(('\n' if i % 3 == 2 else ' ')+(' SP' if i == 31 else f'X{i:02d}')+f'={a:016x}'
                       for i, a in enumerate(fields)).encode()+b'\nPSTATE=0000000060400204 -ZC- EL1t  BTYPE=0\n'
        h.paint(body)
        self.assertEqual(h.latest, {p: 0xffffff for n, p, _, _ in cells[x, y] if n == 42})
        writes = h.writes.copy()
        h.paint(body.replace(b'X04=0000000000000020', b'X04=0000000000000041'))
        self.assertEqual(h.writes, writes)
        lr = fields[30]
        for bad in (body[:-1], body+b'GICv3 ICC_IAR1_EL1\n', body.replace(b'EL1t', b'EL1h'),
                    body.replace(b'0204 ', b'03c4 '), body.replace(b'X04=', b'X03='),
                    body.replace(b'X00=', b'X00=f'), body.replace(f'{lr:016x}'.encode(), f'{lr+4:016x}'.encode())):
            self.assertNotEqual(bad, body)
            with self.assertRaises(ValueError):
                h.paint(bad)
        h.boundary(t.MARK, 46)
        with self.assertRaises(ValueError):
            h.paint(body)
