"""Small synthetic reports and trace contracts. No Surface, descriptor cache, private sources or disk images."""
import copy
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import c2
import cover
import hid as h
import hid_capture
import hid_fixture as f


class Cover(unittest.TestCase):
    def test_report_offsets_and_usage_scopes(self):
        raw = bytes.fromhex('05 01 09 02 a1 01 85 02 15 81 25 7f 75 08 95 02 09 30 09 31 81 06 '
                            'a4 85 03 05 0c 15 00 26 ff 03 75 10 95 01 81 00 b4 95 01 81 03 91 02 b1 03 c0')
        sizes, rows = cover.parse(raw)
        self.assertEqual(sizes, {(128, 2): 4, (128, 3): 3, (144, 2): 2, (176, 2): 2})
        self.assertEqual(rows[128, 2], [(0, 2, 8, 1, 6, ((8, 48), (8, 49)), -127, 127),
                                        (16, 1, 8, 1, 3, (), -127, 127)])
        self.assertEqual(rows[128, 3], [(0, 1, 16, 12, 0, (), 0, 1023)])
        self.assertEqual(rows[144, 2][0][0], 0)

    def test_malformed_descriptor_or_unexpected_cover(self):
        ok = bytes.fromhex('a1018501750895018102c0')
        self.assertEqual(cover.parse(ok)[0], {(128, 1): 2})
        for raw in (b'', bytes(4097), b'\xfe'+ok, b'\x0c'+ok, b'\xb4'+ok, b'\xa4'+ok, b'\xa4'*17+ok,
                    b'\xc0'+ok, ok[:-1], ok[:-2], ok+b'\x09', ok+b'\x09\x01', ok[2:], ok[:2]+ok[4:],
                    ok.replace(b'\x85\x01', b'\x85\x00'), ok.replace(b'\x75\x08', b'\x75\x07'),
                    ok.replace(b'\x75\x08', b'\x75\x21'), ok.replace(b'\x95\x01', b'\x96\x01\x10')):
            with self.subTest(raw=raw[:20]), self.assertRaises(ValueError):
                cover.parse(raw)
        for data in ({}, {'0C8B': ok, '0C8D': ok}, {'09AE': bytes(288), '09AF': bytes(697)}):
            with self.assertRaises(ValueError):
                cover.layout(data)

    def test_no_implicit_network_or_record(self):
        with tempfile.TemporaryDirectory() as work, patch.object(cover, 'ROOT', Path(work)), patch.object(cover, 'fetch') as fetch:
            with self.assertRaises(ValueError):
                cover.audit(record=True)
            with self.assertRaises(ValueError):
                cover.audit()
            build = Path(work)/'build'
            build.mkdir()
            (build/'cover-09AE.hid').symlink_to('not-a-cache')
            with self.assertRaises(ValueError):
                cover.audit(live=True)
            fetch.assert_not_called()

    def test_frame_crc_and_handwritten_reports(self):
        frames, events, packets = f.vectors()
        self.assertEqual((len(frames), len(events), len(packets)), (30, 38, 37))
        self.assertEqual(frames[0][1].hex(), 'aa55400000f84b84ffff')
        self.assertEqual(frames[0][0][16:-2], b'\x01\x02'+bytes(21)+b'\x04')
        self.assertEqual(frames[0][0][-2:].hex(), 'a22c')
        self.assertEqual([r[0][5] for r in frames], list(range(248, 256))+list(range(22)))
        self.assertEqual([bool(r[1]) for r in frames], [True, True, False]*10)
        clean, bad = f.wire_images(frames)
        first = 0
        for frame, *_ in frames:
            after = first+len(frame)
            self.assertEqual(bad[first:after-1], frame[:-1])
            self.assertEqual(bad[after-1] ^ 1, frame[-1])
            first = after
        self.assertEqual(len(clean), len(bad))
        self.assertEqual(len(clean), 1223)
        self.assertEqual(packets[1], b'\x05\x02\0\x04'+bytes(5))
        self.assertEqual(packets[20], bytes.fromhex('1a01faff04000000'))
        self.assertEqual(packets[26], bytes.fromhex('1a000000000001ff'))
        self.assertEqual(packets[-3:], [b'\x05'+bytes(8), b'\x06\0\0', b'\x1a'+bytes(7)])
        with self.assertRaises(ValueError):
            f.pad(0, *((0, 1, 2) for _ in range(6)))

    def test_tracing_never_adds_a_disk_or_display(self):
        for option in ({'virt_ro': True}, {'md': 'hfs'}, {'root_bundle': b''}, {'pair_case': 'match'},
                       {'gop_phase': 3}, {'store_case': 'create'}, {'apfs_case': 'foreign'}, {'app_case': 'wired'},
                       {'commit': ('create', bytes(32))}, {'recovery_guard': True}):
            with self.assertRaises(ValueError):
                c2.stage(None, None, True, hid_case='input', **option)
        with self.assertRaises(ValueError):
            c2.stage(None, None, False, hid_case='input')
        with self.assertRaises(ValueError):
            c2.stage(None, None, True, hid_case='live')
        for extra in ({'nvme': True}, {'data_medium': object()}, {'screenshot': True}, {'graphics': True},
                      {'cpu_model': 'max'}, {'prefix': 'other'}, {'symbols': {}}, {'symbols': {h.EVENT: 1, '_denali_ro_start': 2}}):
            options = {'symbols': {h.EVENT: 1}, 'graphics': False, 'prefix': 'hid-input', 'cpu_model': 'cortex-a710'}
            with self.assertRaises(ValueError):
                c2.trace(None, **(options | extra))

    def test_disabled_device_and_one_change_at_a_time(self):
        rows = [('_IOKitBSDInit', ()), (h.PROBE, ()), ('_IOFindBSDRoot', ())]
        self.assertFalse(h.validate('disabled', rows, [], 0)['registered'])
        for n in (h.PROBE, h.THREAD, h.DELIVERY, h.START, 'kc.start', h.EVENT, '_sam_build_ack', '_sam_s2_enable_clock_64mhz'):
            with self.assertRaises(ValueError):
                h.validate('disabled', [*rows, (n, ())], [], 0)
        meta = [{'normalized_adt': 'seedless', 'staged': {'args': c2.ARGS+' sam-legacy-mouse=1 tcghid='+suffix,
                 'adt_keys': ['TrustCache']}} for suffix in ('1', '1 sp11-sam-hid=1', '2 sp11-sam-hid=1')]
        h.controls(meta)
        for change in ({'sha256': 'different'}, {'args': meta[1]['staged']['args']}, {'adt_keys': ['RAMDisk']}):
            modified = copy.deepcopy(meta)
            modified[2]['staged'].update(change)
            with self.assertRaises(ValueError):
                h.controls(modified)
        meta[1]['normalized_adt'] = 'different'
        with self.assertRaises(ValueError):
            h.controls(meta)

    def test_monitor_needs_root_and_exact_client_teardown(self):
        symbols = {name: i for i, name in enumerate(('_IOFindBSDRoot', h.PROBE, h.EVENT, h.DETACH, '_panic',
                   '_panic_with_options', '_panic_trap_to_debugger', '_IOSetRecoveryBoot', '_PEHaltRestart'), 1)}
        def pc(name, a=0, b=0):
            return f' PC={symbols[name]:016x} X00={a:016x} X01={b:016x}\n'.encode()
        start = pc(h.PROBE)+pc('_IOFindBSDRoot')
        self.assertTrue(hid_capture.Boundary(symbols, 'hid-disabled').feed(start))
        with self.assertRaises(ValueError):
            hid_capture.Boundary(symbols, 'hid-live')
        for case in ('input', 'single-bad-crc'):
            state = hid_capture.Boundary(symbols, 'hid-'+case)
            self.assertFalse(state.feed(start+pc(h.EVENT, 9, 55)+pc(h.DETACH, 55, 8)))
            self.assertFalse(state.feed(pc(h.EVENT, 10)+pc(h.DETACH, 54, 8)))
            stop = pc(h.DETACH, 55, 8)
            for b in stop[:-1]:
                self.assertFalse(state.feed(bytes([b])))
            self.assertTrue(state.feed(stop[-1:]))
            self.assertFalse(state.fatal)
            state.feed(pc('_IOSetRecoveryBoot'))
            self.assertTrue(state.fatal)

    def test_broken_stream_must_have_no_ack_or_injected_event(self):
        damaged = [('_sam_parser_init', (1, 2, 1024, 512))]
        for index in range(0, 1223, 13):
            damaged += [('_sam_parser_push', (1, 4096+index, min(13, 1223-index))), ('_sam_parser_next', (1,))]
        damaged += [('_sam_parser_flush', (1,)), *([('_cover_release', (3, 4)), ('_sam_kbd_release_all', (3,))]*2)]
        h.reception(damaged, True, 4096)
        for wrong in (damaged[:-1], damaged[1:], damaged+[(h.SINKS[0], ())],
                      damaged[:9]+[('_sam_build_ack', ())]+damaged[9:], damaged[:3]+damaged[5:]):
            with self.assertRaises(ValueError):
                h.reception(wrong, True, 4096)
        with self.assertRaises(ValueError):
            h.reception(damaged, True, 4097)

    def test_client_lifetime_after_transient_probe(self):
        dev, parent, client, child = 10, 30, 40, 50
        def call(key, *args):
            return [(h.FAMILY[key], args), ('kc.'+key, args)]
        probe = [(h.ATTACH, (client, dev)), (h.DETACH, (client, dev))]
        rows = [(h.PROBE, ()), (h.THREAD, ()), (h.pair.LOAD, ()), (h.EVENT, (1,)), (h.pair.LOAD, ()), (h.LATE, ()),
                *call('init', dev, 0), (h.ATTACH, (dev, parent)), (h.START, ()), ('kc.start', ()),
                *call('handleStart', dev, parent), (h.DESC, ()), *call('conforms', dev, 1, 2), *call('publish', dev, parent),
                *call('publish', dev, 0), *call('conforms', dev, 1, 6), (h.PUBLISH, (dev, 0)), (h.REGISTER, ()),
                (h.WAIT, (dev, 5000000000)), *probe, *call('interface', dev, 0), (h.ATTACH, (child, dev)),
                (h.PUBLISH, (child, 8)), (h.EVENT, (8,)), (h.ATTACH, (client, child)), *call('open', dev, client, 0),
                (h.EVENT, (9,)), (h.EVENT, (2,)), (h.EVENT, (3,)), ('_sam_parser_init', ()), ('_sam_parser_flush', ()),
                ('_cover_release', ()), ('_cover_release', ()), (h.EVENT, (5,)), (h.EVENT, (6,)), (h.EVENT, (7,)),
                *call('close', dev, client, 0), (h.EVENT, (10,)), (h.DETACH, (client, child))]
        h.lifecycle(rows, dev, parent, client, child)
        for bad in (rows[:-1], rows+probe, rows[:4]+rows[5:], [r for r in rows if r != probe[-1]],
                    [r for r in rows if r[0] != 'kc.open'], rows[:-3]+rows[-1:]+rows[-3:-1]):
            with self.assertRaises(ValueError):
                h.lifecycle(bad, dev, parent, client, child)

    def test_pool_interrupt_and_matching_timestamp(self):
        _, events, reports = f.vectors()
        rows = []
        for i, (kind, a, b, c) in enumerate(events):
            rows.append((h.SINKS[kind-1], (1, a, b, c)))
            if i == 26:
                continue
            j = i-(i > 26)
            n, buffer, stamp = len(reports[j]), 10+j % 8, 100+j
            gate, timed = (1, buffer, 0, 0), (1, stamp, buffer, 0, 0)
            rows.extend([(h.ACTION, (1, 2, n, 0, 0)), (h.HANDLE, gate), ('kc.handle', gate),
                         (h.TIMED, timed), ('kc.timed', timed), (h.DELIVERY, (2, stamp, buffer, 0, reports[j][0], 3)),
                         (h.WITNESS, (1, buffer, n, 0)), (h.EVENT, (4, j+1, n, 0, 1, i+1))])
        self.assertEqual(h.submissions(rows, 1, 2, 3), 37)
        for pos, field in ((0, 1), (1, 2), (2, 1), (3, 2), (4, 1), (5, 2), (6, 0), (6, 1), (6, 2), (6, 4),
                           (6, 5), (7, 3), (8, 4), (-1, 1)):
            bad = rows.copy()
            name, values = bad[pos]
            bad[pos] = name, (*values[:field], values[field] ^ 1, *values[field+1:])
            with self.assertRaises(ValueError):
                h.submissions(bad, 1, 2, 3)
        for bad in (rows[:-1], rows+rows[-1:], rows[:6]+rows[7:]):
            with self.assertRaises(ValueError):
                h.submissions(bad, 1, 2, 3)


if __name__ == '__main__':
    unittest.main()
