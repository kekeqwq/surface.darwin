"""Public lockdown trace contract. Synthetic frames only; no build, guest or device access."""
import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import denali_lockdown_tcg as t
from denali_matching_tcg import Row
from r0 import sha

DOC = json.loads((ROOT/'evidence/denali-lockdown-tcg.json').read_bytes())
RESULT = DOC['result']
PATH = RESULT['interval']


def sample():
    """Derive fake link and frame values independently of any guest pointers."""
    events = PATH['events']
    geometry = {k: tuple(int(n, 16) for n in vals) for k, vals in PATH['regions_offset_size'].items()}
    syms = {key: 0x1000*(i+1) for i, key in enumerate([t.MBUF, t.MARK, t.BOOT, *t.RETURNS])}
    rows = []
    for i, key in enumerate(events):
        frame = (1 if i in (5, 8, 43, 46, 47) else 2 if 11 <= i < 18 else 3 if i in (23, 38, 39, 40)
                 else 4 if 24 <= i < 38 else 0)
        psr = 0x3c4 if key in (t.VM, t.DRAW, t.REPORT, 'draw.return') else 0x204
        rows.append(Row(key, (0, 0, 0, 0), 0x1000-frame*64, 0, 0x0fc0-frame*64, psr))

    def setrow(i, *args, lr=0):
        rows[i] = rows[i]._replace(lr=lr, args=(*args, *([0]*(4-len(args)))))

    def region(i, name, ret=None):
        start, length = geometry[name]
        setrow(i, t.span.VA+start, length, 0, int(events[i] == t.PROTECT), lr=syms[ret] if ret else 0)

    setrow(0, lr=syms[t.BOOT]+0x3cc)
    for i, key in enumerate(('KLD', 'KLDDATA', 'LINKEDIT'), 1):
        region(i, key)
    for n, step in ((4, 48), (42, 49)):
        setrow(n, step, lr=syms[f's{step}.return'])
        setrow(n+1, 8080, step, lr=syms['draw.return'])
        setrow(n+4, 1)
    setrow(10, lr=syms['mbuf.return'])
    for i in range(7):
        setrow(11+i, lr=syms[t.MBUF]+0xdc+i*4)
    setrow(18, lr=syms['mbuf.return'])
    setrow(20, t.span.VA+0x1f44ad, lr=syms['log.return'])
    setrow(22, lr=syms['lock.return'])
    setrow(23, 8080, lr=syms['finalize.return'])
    setrow(24, 1111, 0, lr=syms['prefix.return'])
    region(26, 'PRELINK_TEXT', 'prelink.return')
    region(28, 'PLK_DATA_CONST', 'plkdata.return')
    setrow(30, 9999, lr=syms['alloc.return'])
    setrow(32, 9999, lr=syms['stack.return'])
    region(34, 'BOOTDATA', 'bootdata.return')
    region(36, 'DATA_CONST', 'dataconst.return')
    setrow(39, 7777, 0, lr=syms['deferred.return'])
    setrow(47, 49, lr=syms[t.MARK]+0x90)
    return rows, syms, geometry


class Lockdown(unittest.TestCase):
    def test_public_binding(self):
        src = ROOT/'evidence/denali-counts-tcg.json'
        prior = json.loads(src.read_bytes())['window']['result']
        self.assertEqual(DOC['prior_evidence_sha256'], sha(src))
        self.assertEqual(DOC['tool_sha256'], sha(ROOT/'tools/denali_lockdown_tcg.py'))
        self.assertEqual(DOC['map_sha256'], t.MAP_PIN)
        self.assertEqual(DOC['added_filters'], len(t.EXTRA)+len(t.RETURNS))
        text = json.dumps(RESULT, sort_keys=True, indent=2)+'\n'
        self.assertEqual(hashlib.sha256(text.encode()).hexdigest(), DOC['verified_sha256'])
        self.assertEqual(DOC['verified_sha256'], '1023a159473e439697598d310cf72c8565ef860ce16ad8bcd4cd65c75e8fd4e0')
        self.assertEqual(RESULT['baseline_sha256'], t.GOP_PIN)
        self.assertEqual(RESULT['image'], prior['image'])
        self.assertNotEqual(RESULT['image'], t.window.tcg.FIELD_IMAGE)
        self.assertNotEqual(RESULT['qemu_pid'], prior['qemu_pid'])
        self.assertEqual(RESULT['normalized_efi'], prior['files_normalized'])
        self.assertEqual((RESULT['filtered_records'], RESULT['retained_records']), (471, 250))
        self.assertEqual(RESULT['queries'], prior['queries'])
        for k in ('serial.log', 'banks.bin'):
            self.assertEqual(RESULT['capture'][k], prior['capture'][k])
        self.assertEqual(RESULT['verified_pixels'], 11264)
        self.assertEqual(PATH['regions_offset_size']['PLK_DATA_CONST'], ['0xf00000', '0xbc8000'])
        self.assertTrue(PATH['s48_return_pc_seen'] and PATH['lock_return_pc_seen'])
        self.assertFalse(PATH['s49_return_pc_seen'] or DOC['surface_executed'] or DOC['internal_media_modified'] or
                         DOC['erase_authorized'] or DOC['install_ready'])

    def test_continuations_and_frames(self):
        rows, syms, geometry = sample()
        self.assertEqual(t.interval(rows, syms, geometry), PATH)
        for i, row in enumerate(rows):
            # A link register without the actual return event cannot fill a gap.
            with self.subTest(missing=i), self.assertRaises(ValueError):
                t.interval(rows[:i]+rows[i+1:], syms, geometry)
            bad = rows.copy()
            bad[i] = row._replace(psr=row.psr ^ 0x80)
            with self.subTest(psr=i), self.assertRaises(ValueError):
                t.interval(bad, syms, geometry)
            if row.lr:
                bad[i] = row._replace(lr=row.lr+4)
                with self.subTest(caller=i), self.assertRaises(ValueError):
                    t.interval(bad, syms, geometry)
        for i in (9, 12, 18, 19, 21, 25, 31, 33, 38, 40, 41, 46):
            bad = rows.copy()
            bad[i] = rows[i]._replace(sp=999)
            with self.subTest(switched_stack=i), self.assertRaises(ValueError):
                t.interval(bad, syms, geometry)
        for name in ('s49.return', '_kernel_list_tests', '_PE_lockdown_iokit', '_bsd_init'):
            with self.subTest(late=name), self.assertRaises(ValueError):
                t.interval([*rows, rows[-1]._replace(name=name)], syms, geometry)

    def test_ranges_and_roles(self):
        rows, syms, geometry = sample()
        for i, slot in ((1, 1), (2, 0), (3, 0), (4, 0), (8, 0), (20, 0), (23, 0), (24, 1), (26, 2), (28, 0),
                        (28, 1), (32, 0), (34, 0), (36, 1), (39, 1), (42, 0), (46, 0), (47, 0)):
            args = list(rows[i].args)
            args[slot] ^= 1
            bad = rows.copy()
            bad[i] = rows[i]._replace(args=tuple(args))
            with self.subTest(at=(i, slot)), self.assertRaises(ValueError):
                t.interval(bad, syms, geometry)
        with self.assertRaises(ValueError):
            t.interval(rows, syms, geometry | {'PLK_DATA_CONST': (0xefc000, 0xbcc000)})
