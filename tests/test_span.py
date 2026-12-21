"""Synthetic C2 span oracles. No firmware, guest, device, private log or real entropy needed."""
import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import adt
import guard
import lease
import span
import span_capture as capture
import span_image as s
import span_kernel as k
import span_trace as t
import span_window as w

P = s.PAGE
A, B, C, D = 0x7c470000, 0x7cb40000, 0x7cb41000, 0x7cb44000
BAD = [(A, B), (C, D)]
OUTSIDE = [(s.BANK, s.BANK+2*s.MIB), (w.LIMIT+65536, w.LIMIT+65536+s.MIB)]


def tree(slots=64):
    def node(name, fields, children):
        result = struct.pack('<2I', 1+len(fields), len(children))
        for key, value in [(b'name', name+b'\0'), *fields]:
            result += struct.pack('<32sI', key, len(value))+value+bytes(-len(value) % 4)
        return result+b''.join(children)
    def blob(n):
        memory = node(b'memory-map', [(b'TrustCache', bytes(16))], [])
        fields = [(b'random-seed', bytes(256)), (b'darwinboot-memory-excluded', bytes(slots*16)),
                  (b'darwinboot-memory-outside', bytes(1024)), (b'darwinboot-loader-inputs', bytes(64))]
        return node(b'root', [(b'pad', bytes(n))], [node(b'chosen', fields, [memory])])
    return blob(14072+16*slots-len(blob(0)))


def layout(short=False):
    excluded = [(A, D)] if short else BAD
    return w.Handoff(excluded, OUTSIDE, s.SIZE-w.total(excluded), 'f'*64, 'c'*64, P if short else 0)


def cursor(entries):
    pcs = {name: 0x1000+4*i for i, (name, state, _) in enumerate(entries) if state is not None}
    return pcs, [(name, (*(() if state is None else (pcs[name], state)), *values)) for name, state, values in entries]


class Window(unittest.TestCase):
    def test_geometry_and_types(self):
        block = [7, 3*P, 0, 2, 8]
        self.assertEqual(w.descriptors(block+[5, P, 0, 2, w.RUNTIME+8]), [(P, 3*P, 5), (3*P, 5*P, 7)])
        for i, value in ((0, 13), (1, 1), (1, (1 << 64)-P), (2, 1), (3, 0), (3, 1 << 52), (4, w.RUNTIME+8)):
            with self.assertRaises(ValueError):
                w.descriptors([*block[:i], value, *block[i+1:]])
        for malformed in ([], block[:-1], block+block, block+[3, 2*P, 0, 2, 8]):
            with self.assertRaises(ValueError):
                w.descriptors(malformed)

    def test_holes_boot_services_and_loader_data(self):
        m = [(P, 2*P, 7), (2*P, 3*P, 1), (3*P, 4*P, 2), (4*P, 6*P, 4), (7*P, 8*P, 7), (8*P, 9*P, 3)]
        self.assertEqual(w.holes(0, 10*P, w.runs(m, w.TYPES, 0, 10*P)), [(0, P), (4*P, 7*P), (8*P, 10*P)])
        for bad in ([(P, P)], [(0, 2*P), (P, 4*P)], [(P, P+1)], [(P, 11*P)]):
            with self.assertRaises(ValueError):
                w.holes(0, 10*P, bad)

    def test_selection_requires_conventional_head_and_offset(self):
        candidate = s.PA-0x4000
        section = s.PA+s.HEAD-P
        for kind in (1, 2, 3, 4, 9):
            with self.assertRaises(ValueError):
                w.select([(candidate, section, 7), (section, w.LIMIT, kind)])
        self.assertEqual(w.select([(candidate, section, 7), (section, w.LIMIT, 7)]), s.PA)
        alt = 0x90000000
        self.assertEqual(w.select([(candidate, section+P, 7), (alt, alt+s.SIZE+0x4000, 7)]), alt+0x4000)
        self.assertEqual(w.select([(candidate, w.LIMIT, 7), (alt, alt+s.SIZE+0x4000, 7)]), s.PA)

    def test_exterior_only_large_inward_aligned_conventional_runs(self):
        m = [(s.BANK+P, s.BANK+s.MIB, 7), (s.BANK+s.MIB, s.BANK+2*s.MIB, 7),
             (s.BANK+2*s.MIB, s.PA, 1), (s.PA, w.LIMIT, 7), (w.LIMIT, s.END-s.MIB, 4), (s.END-s.MIB, s.END, 7)]
        self.assertEqual(w.exterior(m), [(s.BANK+65536, s.BANK+2*s.MIB), (s.END-s.MIB, s.END)])
        self.assertEqual(w.exterior([(s.BANK+1, s.BANK+s.MIB, 7)]), [])
        self.assertEqual(w.exterior([(s.BANK, s.END, 7)]), [(s.BANK, s.PA & -65536), ((w.LIMIT+65535) & -65536, s.END)])

    def test_cap_does_not_discard_last_exclusion(self):
        self.assertEqual(w.compact(BAD, 1), [(A, D)])
        self.assertEqual(w.total(w.compact(BAD, 1))-w.total(w.compact(BAD, 64)), P)
        self.assertEqual(layout().decisions(s.TOP)[2], (B, P, 0))
        self.assertEqual(layout(True).decisions(s.TOP)[1], (A, D-A, 1))
        for bad, cap in ((BAD, 0), (BAD, 2), (BAD[::-1], 1), ([(s.PA, A)], 64), ([(A, w.LIMIT+P)], 1)):
            with self.assertRaises(ValueError):
                w.compact(bad, cap)

    def test_entire_boot_arguments_and_video(self):
        for n, video, usable, expected in (
                (15096, s.VIDEO, 898813952, 'ad1fe15a0c10175e89bcadd23ff5807216cad4c2242705ec3916438e2ffbea49'),
                (14088, s.VIDEO, 898809856, '701079b2fb9e07b41697e70fc5cb269847befec4eb41b31fa4ea4808ea120bc5'),
                (15096, (0,)*6, 901959680, 'dd348ac47efe4b516729c923251d6bf4853c492e12556f0d45d7b7257eafc737')):
            args = w.arguments(n, video, usable)
            self.assertEqual(len(args), 0x480)
            self.assertEqual(s.digest(args), expected)
            self.assertEqual(struct.unpack('<HHI10QIIQI1024sIQQ', args),
                             (2, 2, 0, s.VA, s.PA, s.SIZE, s.TOP, *video, 0, 0, s.VA+s.TREE-s.PA, n,
                              s.ARGS.encode().ljust(1024, b'\0'), 0, 0, usable))
        for n, v, usable in ((15095, s.VIDEO, 898813952), (15096, (1,)*6, 898813952), (15096, s.VIDEO, s.SIZE)):
            with self.assertRaises(ValueError):
                w.arguments(n, v, usable)

    def test_tree_empty_records_and_zero_padding(self):
        for slots in (1, 64):
            raw = tree(slots)
            holes = w.compact(BAD, slots)
            result = adt.decode(w.populated(raw, slots, holes, OUTSIDE))
            chosen = result['/chosen']
            self.assertEqual(chosen['darwinboot-memory-excluded'],
                             b''.join(struct.pack('<QQ', a, b-a) for a, b in holes)+bytes((slots-len(holes))*16))
            self.assertEqual(chosen['darwinboot-memory-outside'][32:], bytes(992))
            self.assertEqual(chosen['darwinboot-loader-inputs'], (bytes(16)+b'\xff'*4+bytes(12))*2)
            self.assertEqual(result['/chosen/memory-map']['TrustCache'], struct.pack('<QQ', s.TRUST, 451264))
            self.assertEqual(chosen['random-seed'], bytes(256))
            self.assertEqual(raw, tree(slots))

    def test_reject_dirty_placeholders_and_ambiguous_properties(self):
        raw = tree()
        dirty = s.dirty_slot(raw)
        self.assertEqual(sum(a != b for a, b in zip(raw, dirty, strict=True)), 1)
        with self.assertRaises(ValueError):
            s.dirty_slot(dirty)
        for key, size in (('random-seed', 256), ('TrustCache', 16), ('darwinboot-loader-inputs', 64),
                          ('darwinboot-memory-excluded', 1024), ('darwinboot-memory-outside', 1024)):
            pos = s.property_offset(raw, key, size)+size-1
            with self.assertRaises(ValueError):
                w.populated(raw[:pos]+b'\x01'+raw[pos+1:], 64, BAD, OUTSIDE)
            with self.assertRaises(ValueError):
                s.property_offset(raw*2, key, size)
        with self.assertRaises(ValueError):
            w.populated(tree(1), 1, BAD, OUTSIDE)


class Observation(unittest.TestCase):
    def test_cursor_order_grammar_and_boundary(self):
        good = [t.record(r) for r in (b'@vcpu 0 7', b'@abc 1010 600003c4 0', b'@end')]
        def consume(rows):
            trace = t.Trace({'abc': 0x1010}, rows)
            trace.expect('vcpu', None, 0, 7)
            trace.expect('abc', 0x600003c4, 0)
            trace.expect('end', None)
            trace.finish()
        consume(good)
        for bad in [*t.alterations(good), good[::-1], good+[('x', ())]]:
            with self.assertRaises(ValueError):
                consume(bad)
        for line in (b'', b' @pc', b'@error a', b'@mismatch dead', b'@x 00', b'@x 0x1', b'@z -1', b'@pc 1 ',
                     b'@abc  0', b'@x ff\r', b'@x '+b'a'*17, b'@z '+b'a'*65):
            with self.assertRaises(ValueError):
                t.record(line)

    def test_transition_and_physical_payload(self):
        for graphic in (True, False):
            for short in (True, False):
                model = layout(short)
                driver = s.LOADER[graphic]
                entries = []
                for a, b in ([(s.PA+s.HEAD, A)]+([] if short else [(B, C)])+[(D, w.LIMIT)]):
                    lr = driver+(0x3bec if b == w.LIMIT else 0x3bb4)
                    entries.extend([('flush', 0x200002c5, (a, b-a, lr, t.FRAME)), ('flushed', t.MASKED, (b, b, lr, t.FRAME))])
                first = (s.BOOT, s.ENTRY, s.PA, s.HEAD)
                lr = driver+0x3c18
                screen = (s.VIDEO[0], 1920000) if graphic else (0, 0)
                branch = (*first, 0x30d00988, s.PA+s.HEAD, lr, t.FRAME, 0x30d00988)
                entries.extend([('enter', t.MASKED, (*first, *screen, lr, t.FRAME, 0x30d0198d, *((0,) if graphic else ()))),
                                ('branch', 0x600003c5, branch), ('physical', 0x600007c5,
                                 (*branch, *((576,) if graphic else ()), model.boot_sha, model.tree_sha, s.CACHE, 'e'*64))])
                pc, rows = cursor(entries)
                self.check_edits(pc, rows, t.entry, graphic, model, {'loaded_sha256': 'e'*64}, s.CACHE)

    def check_edits(self, pc, rows, func, *args):
        trace = t.Trace(pc, rows)
        func(trace, *args)
        trace.finish()
        for changed in t.alterations(rows):
            with self.assertRaises(ValueError):
                trace = t.Trace(pc, changed)
                func(trace, *args)
                trace.finish()

    def test_page_counts_and_aperture_runs(self):
        start = 0x50b16000
        for short in (False, True):
            model = layout(short)
            marked = 1747+int(short)
            available = 0x2ce1b-int(short)
            free = 0x2c479-int(short)
            entries = [('_initialize_ram_ranges', k.EARLY, ()), ('available', k.EARLY,
                       (start, start, w.LIMIT, marked*P, available, available)),
                       ('_pmap_startup', k.EARLY, (0x50c56000, 0x2ccdb-int(short))), ('enumerate', None, (0x514b8, free))]
            runs = [(0x514b8, 0x2afb8, 0), (A//P, 1748 if short else 1744, 1)]
            runs += [] if short else [(B//P, 1, 0), (C//P, 3, 1)]
            runs.append((D//P, 0x14c0, 0))
            entries.extend(('pages', None, r) for r in runs)
            entries.append(('counted', k.EARLY, (w.LIMIT, 0, 0x514b8, 0x2cb4c, marked, free)))
            runs[0] = (s.TOP//P, (A-s.TOP)//P, 0)
            entries.append(('_pmap_init', k.EARLY, (*k.memory(model, start),
                            *(x for a, n, flag in runs for x in (a*P, n*P, 1-flag)))))
            self.check_edits(*cursor(entries), k.pages, model)

    def test_deferred_page_origin_and_zero_length_drop(self):
        entries = []
        received = 0
        for pn, size in ((0x4d320, 4), (0x50728, 8), (0x4dd40, 0x2620), (0x50730, 0xd4)):
            if pn == 0x50730:
                entries.extend([('_machine_lockdown', k.LATE, ()), (k.STATIC, 0x80400204, (0, received))])
            entries.extend([(k.STATIC, 0x80400204, (size*P, received)), ('reclaimed', None, (pn, size))])
            received += size
        entries.extend([('_vm_page_free_list', k.LATE, (1, 0, 0x1000+4*(len(entries)+1), 9984)),
                        ('released', 0x20400204, (9984,))])
        self.check_edits(*cursor(entries), k.reclaim)

    def test_proxy_provider_and_key(self):
        a, b, key, var, inner = guard.SET_CHAIN
        p, symbol, value, name, handler = (s.VA+n*16 for n in range(5))
        entries = [(guard.UNPACK, 0x60400bc4, ()), (a, 0x400bc4, (p, symbol, value, 0x1018)),
                   (b, 0x4003c4, (p, symbol, value, 0x1014)), (key, 0x804003c4, (p, name, value)),
                   (var, 0x20400bc4, (handler, name, value)), (inner, k.EARLY, (handler, name, value)),
                   ('init_set_result', k.EARLY, (1,))]
        self.check_edits(*cursor(entries), k.proxy)

    def test_only_one_late_initializer_and_only_before_autoconfiguration(self):
        model = layout()
        counts = (w.LIMIT, 0, 0x514b8, 183116, 1747, 181369)
        state = (*counts[:5], counts[5]+9984, 1, 1, 0x20000, *(0,)*9, 123, 123, *(0,)*15,
                 0, 0, 9984, 1, 0, model.usable)
        names = ['_PE_lockdown_iokit', '_StartIOKitMatching', *[k.CPP]*25, '__ZN6ArmCpu5startEP9IOService',
                 '_bsd_init', '_bsd_bufferinit', '_ml_unsafe_kernel_text', '_ml_unsafe_kernel_text',
                 '_IOKitBSDInit', '_IOFindBSDRoot']
        pc = {name: 0x1000+i*4 for i, name in enumerate(dict.fromkeys(names))}
        rows = [(name, (pc[name], flags)) for i, name in enumerate(names) for flags in
                [0x60400a04 if i == 27 else 0x20400204 if i == 30 else k.LATE]]
        rows[-1] = ('_IOFindBSDRoot', (*rows[-1][1], *state))
        rows.append(('end', ()))
        optional = (k.CPP, (pc[k.CPP], k.LATE))
        def run(trace):
            cur = t.Trace(pc, trace)
            counts_now = k.search(cur, counts, 9984, model)
            cur.finish()
            return counts_now
        self.assertEqual(run(rows), (123, 0))
        self.assertEqual(run(rows[:30]+[optional]+rows[30:]), (123, 1))
        for index in (0, 28, 31, 32, 33):
            with self.assertRaises(ValueError):
                run(rows[:index]+[optional]+rows[index:])
        with self.assertRaises(ValueError):
            run(rows[:30]+[optional, optional]+rows[30:])

    def test_no_power_writes_or_incomplete_records(self):
        hdr = b'@vcpu 0 7\n'
        for event in (b'virtio_blk_handle_write vdev 0x11 req 0x22 sector 1 nsectors 1', b'pflash_sector_erase_start',
                      b'qemu_system_shutdown_request', b'qemu_system_powerdown_request', b'@error pc', b'@mismatch pc',
                      b'arm_psci_call PSCI Call x0=0x0000000084000009', b''):
            with self.assertRaises(ValueError):
                t.parse(hdr+b'@driver 0 0\n'+event+b'\n@end\n', b'x', 'ramfb')
        for raw in (hdr[:-1], hdr+b'@end\n', hdr+b'x'*capture.LIMIT):
            with self.assertRaises(ValueError):
                t.parse(raw, b'x', 'ramfb')


class Isolation(unittest.TestCase):
    def test_machine_rejects_extra_media_and_reused_vars(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d).resolve()
            qemu = tmp/'bin/qemu-system-aarch64'
            qemu.parent.mkdir()
            qemu.write_bytes(b'path marker only')
            share = tmp/'share/qemu'
            share.mkdir(parents=True)
            (share/'edk2-arm-vars.fd').write_bytes(b'test')
            with patch.dict(os.environ, QEMU_SHARE=str(share)), patch('shutil.which', return_value=str(qemu)), \
                    patch.object(lease, 'firmware', return_value=(qemu, share)), \
                    patch.object(lease, 'digest', side_effect=lambda p: s.QEMU if p == qemu else lease.FIRMWARE['edk2-arm-vars.fd']):
                cmd = capture.command(tmp, 'ramfb')
                self.assertEqual(cmd.count('-drive'), 3)
                self.assertIn('if=none,id=esp,format=raw,readonly=on,file=fat:synthetic', cmd)
                self.assertEqual(cmd[cmd.index('-smp')+1], '1')
                self.assertEqual(cmd[cmd.index('-plugin')+1], './span.bundle')
                for case in ('ramfb', 'external'):
                    with self.assertRaises(ValueError):
                        capture.command(tmp, case)
                (tmp/'vars.fd').unlink()
                with patch.object(capture.probe, 'tcg_args', return_value=cmd+['-drive', 'extra']), self.assertRaises(ValueError):
                    capture.command(tmp, 'ramfb')

    def test_case_and_esp_pins(self):
        files = s.expected_files('headless')
        self.assertEqual(files, s.expected_files('ramfb'))
        self.assertEqual(len(files), 6)
        for name in ('dirty-slot', 'one-slot'):
            self.assertEqual([k for k, v in s.expected_files(name).items() if files[k] != v], [s.ADT])
            with self.assertRaises(ValueError):
                capture.capture(None, name, files, 'test')
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d).resolve()
            with self.assertRaises(ValueError):
                s.check_tree(tmp, {**files, 'other': ''})
            (tmp/'synthetic').symlink_to(tmp)
            with self.assertRaises(ValueError):
                s.check_tree(tmp, files)
        with self.assertRaises(ValueError):
            s.expected_files('surface')

    def test_recorded_stamps_require_all_logs(self):
        with tempfile.TemporaryDirectory() as d:
            logs = Path(d).resolve()
            with self.assertRaises(ValueError):
                span.fingerprint(logs)
            for case in s.CASES:
                lease.store(logs/(case+'-events.log'), b'evt')
                lease.store(logs/(case+'-console.log'), b'serial')
                lease.store(logs/(case+'.json'), span.encode({'case': case, 'events_sha256': s.digest(b'evt'),
                            'result': {'devices': {'console_sha256': s.digest(b'serial')}}}))
            self.assertEqual(len(span.fingerprint(logs)), 64)
            path = logs/'ramfb-events.log'
            path.unlink()
            lease.store(path, b'changed')
            with self.assertRaises(ValueError):
                span.fingerprint(logs)

    def test_no_overwrite_even_dangling_link(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d).resolve()
            base = tmp/'recorded'
            with patch.multiple(span, OUT=tmp, BASELINE=base, EVIDENCE=tmp/'report.json'):
                base.symlink_to(tmp/'gone')
                for modes in ((True, False), (True, True), (False, True)):
                    with self.assertRaises(ValueError):
                        span.paths(*modes)
                base.unlink()
                (tmp/'report.json').write_text('old')
                with self.assertRaises(ValueError):
                    span.paths(True, False)
                self.assertEqual((tmp/'report.json').read_text(), 'old')


if __name__ == '__main__':
    unittest.main()
