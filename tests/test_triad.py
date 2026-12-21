"""Triad controls use tiny local files and synthetic checkpoints, never IPSW data, devices or an emulator."""
import copy
import hashlib
import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import app
import c2
import guard
import nvme
import pair
import triad
import triad_build
import triad_capture as cap
import triad_fixture as f
import triad_trace as t

DEVICES = [720, 910, 1150]


def event(*args):
    return cap.EVENT, args


def sequence(bad):
    rows = [(name, ()) for name in (pair.SOURCE, pair.LOAD, app.POLICY, *[pair.HEADER]*3, pair.LOAD, *pair.LATE,
                                    pair.CREATE, pair.SERVICE, pair.ROOT_SERVICE, pair.OPEN, pair.WINDOW)]
    rows += [event(1, 0, 1, 3), (cap.READ, (0, 4096, 1, 43)), event(2, 3, 1, 2)]
    for i, (offset, pages) in enumerate(((4268288, 27644), (4295936, 5564), (4301568, 104))):
        rows += [(app.CONFIG, ()), (app.CACHED, ()), (pair.HEADER, ())]
        rows += [(cap.READ, (0, offset+j, min(32, pages-j), 43)) for j in range(0, pages, 32)]
        if not bad or i != 2:
            rows.append(event(3, i, DEVICES[i], i+1))
    if bad:
        for i in (2, 1, 0):
            rows += [event(4, i, DEVICES[i], int(i < 2)), (pair.FREE, (DEVICES[i],))]
        rows.append(event(5, 1, 2, 4))
    else:
        rows.append((pair.PUBLISH, ()))
    return rows


def traffic():
    rows = []
    for i in (1, 2, 0):
        dev = DEVICES[i]
        rows.append((app.DEVICE, (dev, 12)))
        for page in (0, 1):
            rows += [(app.REQUEST, (dev, 9, page*8, 8, 0, 99)), (cap.READ, (0, t.IMAGES[i]+page, 1, 493))]
            if page == 0:
                rows.append((cap.READ, (0, t.HASHES[i], 1, 12288)))
            rows += [(pair.CHECK, (88, 0, 493, 4096, 42)), (t.POLL, ()), event(9, dev, 0, 4096)]
        rows.append(event(6, i, dev, 1))
    return rows+[event(7, 0, 3, 3)]


class Triad(unittest.TestCase):
    def test_namespace_bounds_and_distinct_queue(self):
        disk = f.geometry()
        self.assertEqual((disk.geometry.lbas, disk.geometry.block), (34447360, 512))
        self.assertEqual(disk.primary[512:], disk.backup[:-512])
        self.assertFalse(any(disk.primary[640:]))
        entry = disk.primary[512:640]
        self.assertEqual(struct.unpack_from('<QQ', entry, 32), (32768, 0x20d1fff))
        self.assertEqual(entry[56:70].decode('utf-16le'), 'C2Triad')
        self.assertEqual((f.SPAN, f.TAIL, f.LEAD), (17603493888, 147 << 20, 17 << 20))
        self.assertEqual(sum(f.PAGES), 4263936)
        self.assertEqual(sum(f.TABLES), 33312)
        q = triad_build.transport()
        self.assertIn('C2TriadOnly'.ljust(20), q['nvme_ro.c'])
        self.assertNotIn('C2Synthetic', q['nvme_ro.c'])
        self.assertIn('ROOT_PAGES 4297728u', q['nvme_window.h'])
        self.assertIn('ROOT_SECTORS 34447360u', q['nvme_window.h'])
        self.assertIn('denali_triad_event(17, rc', q['virt_nvme.cpp'])
        with self.assertRaises(ValueError):
            nvme.check_bus('', '', 0, system=True, triad=True)
        with self.assertRaisesRegex(ValueError, 'CIDs'):
            nvme.check_bus('', '', 44545, triad=True)

    def test_flat_offsets_and_readback(self):
        self.assertEqual(len(f.SLICES), 13)
        self.assertEqual(sum(n for _, n, _ in f.SLICES), f.SECTORS*512)
        for name, size in zip(f.NAMES, f.SIZES, strict=True):
            at = 0
            for path, n, offset in f.SLICES:
                if name == path:
                    self.assertEqual(offset, at)
                    self.assertTrue(0 < n < 2**31 and not n%4096)
                    at += n
            self.assertEqual(at, size)
        self.assertIn(b'RW 2617344 FLAT "os.bin" 25690112', f.descriptor())
        with (tempfile.TemporaryFile() as tiny, patch.object(f, 'SLICES', (('img', 8192, 4096),)),
              patch.object(f, 'SECTORS', 16), patch.object(f.subprocess, 'check_output') as qemu):
            tiny.write(b'a'*4096+b'b'*4096+b'c'*4096)
            tiny.flush()
            qemu.return_value = b''.join(f'{i:08x}:  '.encode()+((b'62 ' if i < 4096 else b'63 ')*16)+b' text\n'
                                          for i in range(0, 8192, 16))
            f.check_edges(None, {'img': tiny})
            self.assertEqual(qemu.call_args.args[0][:4], ['qemu-io', '-r', '-f', 'vmdk'])
            qemu.return_value = qemu.return_value.replace(b':  63 ', b':  62 ', 1)
            with self.assertRaises(ValueError):
                f.check_edges(None, {'img': tiny})

    def test_private_backings_and_mutated_descriptor(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d).resolve()
            tmp = root/'tcg-triad-test'
            tmp.mkdir(mode=0o700)
            with (patch.object(f.volumes, 'ARTIFACTS', root),
                  patch.object(f, 'references', return_value=(b'', {}, {})), patch.object(f, 'lead', return_value=b'z'),
                  patch.object(f, 'LEAD', 1), patch.object(f, 'SIZES', (1, 1, 1)), patch.object(f.subprocess, 'check_output') as qemu):
                if not os.getuid():
                    with self.assertRaises(ValueError):
                        f.private(tmp)
                    return
                f.private(tmp)
                alias = root/'tcg-triad-link'
                alias.symlink_to(tmp)
                with self.assertRaises(ValueError):
                    f.private(alias)
                raw = tmp/'mock.raw'
                raw.symlink_to(root/'absent')
                with self.assertRaises(ValueError):
                    f.private(tmp)
                raw.unlink()
                tmp.chmod(0o755)
                with self.assertRaises(ValueError):
                    f.private(tmp)
                tmp.chmod(0o700)
                for name, data in ((f.FILE, f.descriptor()), ('lead.bin', b'z'), ('os.bin', b'j')):
                    (tmp/name).write_bytes(data)
                    (tmp/name).chmod(0o400)
                with (patch.object(f, 'IMAGES', (tmp/'os.bin',)), self.assertRaisesRegex(ValueError, 'original as guest'),
                      f.disk(tmp, 'match')):
                    self.fail('source path in guest')
                desc = tmp/f.FILE
                desc.chmod(0o600)
                desc.write_bytes(f.descriptor().replace(b'app.bin', b'bad.bin'))
                desc.chmod(0o400)
                with self.assertRaisesRegex(ValueError, 'changed triad descriptor'), f.disk(tmp, 'match'):
                    self.fail('mutable namespace')
                qemu.assert_not_called()

    def test_one_bit_on_last_table_only(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d).resolve()
            records, headers = {}, {}
            for i, name in enumerate(f.LABELS):
                table = bytes([i+6])*4096
                header = bytes(88)+hashlib.sha256(table).digest()+bytes(424)
                headers[name] = header
                records[name] = {'envelope_sha256': hashlib.sha256(header+table).hexdigest(),
                                 'envelope_sha384': hashlib.sha384(header+table).hexdigest()}
                for ext, payload in (('vroot', table), ('manifest', header+table)):
                    path = root/(name+'.'+ext)
                    path.write_bytes(payload)
                    path.chmod(0o400)
            with patch.object(f.volumes, 'ARTIFACTS', root), patch.object(f, 'TABLES', (1, 1, 1)):
                good, bad = (list(f.table_chunks(case, headers, records)) for case in f.CASES)
                self.assertEqual(good[:2], bad[:2])
                self.assertEqual(bad[-1], (good[-1][0], good[-1][1][:-1]+b'\x09'))
                self.assertEqual(good, list(f.table_chunks('match', headers, records)))
                records['SystemOS']['envelope_sha384'] = 'unknown'
                with self.assertRaises(ValueError):
                    list(f.table_chunks('bad-table', headers, records))

    def test_profile_and_monitor_isolation(self):
        for options in ({'md': 'hfs'}, {'store_case': 'create'}, {'pair_case': 'match'}, {'recovery_guard': True},
                        {'system_case': 'verified'}, {'hid_case': 'input'}, {'app_case': 'wired'}, {'root_bundle': b'x'},
                        {'virt_ro': True}, {'apfs_case': 'match'}, {'commit': ('create', bytes(32))}, {'gop_phase': 1}):
            with self.assertRaises(ValueError):
                c2.stage(None, None, True, triad_case='match', **options)
        for case in ('foreign', 'verified', 'bad-media', '/dev/disk0', b'match'):
            with self.assertRaises(ValueError):
                c2.stage(None, None, True, triad_case=case)
        symbols = dict.fromkeys(cap.REQUIRED, 1)
        self.assertFalse({pair.EVENT, pair.READ, app.START}.intersection(symbols))
        for missing in (guard.SPIN, guard.WRITE, cap.EVENT, cap.LIMIT, t.queue.CLOSE, pair.AUDIT, 'init_set_result'):
            args = symbols.copy()
            del args[missing]
            with self.assertRaises(ValueError):
                c2.trace(None, args, False, 'triad-match', 'cortex-a710', nvme=True)
        for extra in ({'screenshot': True}, {'data_medium': b'x'}, {'nvme': False}):
            with self.assertRaises(ValueError):
                c2.trace(None, symbols, False, 'triad-match', 'cortex-a710', **{'nvme': True, **extra})
        with self.assertRaises(ValueError):
            c2.trace(None, symbols, True, 'triad-match', 'cortex-a710', nvme=True)
        with self.assertRaises(ValueError):
            c2.trace(None, {**symbols, pair.EVENT: 2}, False, 'triad-match', 'cortex-a710', nvme=True)

    def test_protected_reference_views(self):
        anchor = b'y'*395
        rows = [(pair.HEADER, (4176+i*544, 544, 1100, 1, 414, 555)) for i in range(3)]
        for i, dev in enumerate(DEVICES):
            start = 8192+i*4096
            rows += [(app.CONFIG, (dev, 22, t.IMAGES[i]*4096, f.SIZES[i])),
                     (app.CACHED, (dev, 4176+i*544, f.TABLES[i]*4096)),
                     (pair.HEADER, (start, 544, start+4096-395, 1, 414, dev+0xf8))]
        def check(data):
            return t.policy(data, anchor, 1100, anchor)
        self.assertEqual(check(rows), (DEVICES, 414))
        for idx, field in ((0, 2), (1, 0), (1, 4), (2, 3), (2, 5), (3, 2), (4, 1), (5, 5), (7, 2), (8, 0), (9, 3), (11, 2)):
            name, fields = rows[idx]
            with self.assertRaises(ValueError):
                check(rows[:idx]+[(name, (*fields[:field], fields[field]+1, *fields[field+1:]))]+rows[idx+1:])
        with self.assertRaises(ValueError):
            t.policy(rows, b'w'*395, 1100, anchor)

    def test_table_order_and_reverse_rollback(self):
        for bad in (True, False):
            rows = sequence(bad)
            self.assertEqual(t.preparation(rows, DEVICES, bad), len(rows))
            self.assertEqual(sum(r[2] for n, r in rows if n == cap.READ), 33313)
            for wrong in (rows[:-1], rows[:25]+rows[26:], rows[:-3]+rows[-2:]+rows[-3:-2],
                          rows[:45]+[(app.DEVICE, (DEVICES[0], 12))]+rows[45:],
                          rows[:25]+[(cap.READ, (0, 4268288, 32, 99))]+rows[26:]):
                with self.assertRaises(ValueError):
                    t.preparation(wrong, DEVICES, bad)
            with self.assertRaises(ValueError):
                t.preparation(rows, DEVICES, not bad)

    def test_three_caches_and_no_early_publishing(self):
        rows = traffic()
        def check(data):
            return t.transfers(data, DEVICES, 42, False)
        stats, copies, ready, done = check(rows)
        self.assertEqual((copies, ready, done), (6, 3, True))
        self.assertTrue(all(s['cache_fills'] == s['cache_hits'] == 1 for s in stats.values()))
        self.assertEqual(check(rows[:-2])[1:], (6, 2, False))  # root device selected before publisher's last wait returns
        for wrong in (rows[1:], rows[:3]+rows[4:], rows[:2]+[rows[1]]+rows[2:], rows+[rows[-1]],
                      rows[:3]+[(cap.READ, (0, t.HASHES[0], 1, 12288))]+rows[4:], rows[:5]+rows[6:],
                      rows[:4]+[(pair.CHECK, (88, 0, 494, 4096, 42))]+rows[5:], rows[:-3]+rows[-2:],
                      [(app.DEVICE, (DEVICES[0], 12))]+rows[1:], rows[:-2]+[event(6, 0, DEVICES[0], 0)]+rows[-1:]):
            with self.assertRaises(ValueError):
                check(wrong)
        with self.assertRaises(ValueError):
            t.transfers(rows, DEVICES, 42, True)

    def test_original_root_errno_and_device(self):
        rows = [(n, ()) for n in ('_IOKitBSDInit', '_IOFindBSDRoot', '_vfs_mountroot', '_VFS_ROOT', '_IOSecureBSDRoot', '_VFS_ROOT')]
        rows += [(pair.IOCTL, (42, 0x80046833, 0, 0)), (app.BIND, (123,)), (app.AUTH, (44, 50, 0)),
                 (app.AUTH, (DEVICES[0], 50, 0)), (pair.AUDIT, (80, 1, 123)), event(8, 123, 123, 3)]
        self.assertEqual(t.root(rows, DEVICES, False), 80)
        self.assertIsNone(t.root([], DEVICES, True))
        for index, replacement in ((6, (42, 0x80046833, 1, 0)), (7, (124,)), (8, (DEVICES[2], 50, 0)),
                                   (9, (DEVICES[1], 50, 0)), (9, (DEVICES[0], 51, 0)), (10, (0, 1, 123)),
                                   (10, (80, 0, 123)), (11, (8, 124, 123, 3)), (11, (8, 123, 123, 2))):
            with self.assertRaises(ValueError):
                t.root(rows[:index]+[(rows[index][0], replacement)]+rows[index+1:], DEVICES, False)
        for bad in (rows[:6]+rows[7:], rows+rows[-1:], rows[:6]+rows[6:7]+rows[6:]):
            with self.assertRaises(ValueError):
                t.root(bad, DEVICES, False)
        with self.assertRaises(ValueError):
            t.root(rows, DEVICES, True)

    def test_stop_after_rollback_not_timeout(self):
        stats = t.transfers([], DEVICES, 42, True)[0]
        rows = [event(5, 1, 2, 4), (cap.STOP, ()), (t.queue.CLOSE, ()), (t.queue.CLOSED, ()), event(17, 0, 33323, 1),
                event(13, 0, 0, 0), event(14, 0, 0, 0), event(15, 0, 0, 0), event(16, 2048, 0, 0),
                ('_panic', (10,)), ('_panic_trap_to_debugger', (10,)), (guard.SPIN, ())]
        def check(data):
            t.terminal(data, 'bad-table', {'reads': 33323}, stats, 0, lambda address: pair.PANICS['bad-table'])
        check(rows)
        for wrong in (rows[:-1], rows[:2]+rows[3:], rows+[(cap.READ, (0, 4096, 1, 99))],
                      rows[:4]+[event(17, 0, 33323, 0)]+rows[5:], rows[:8]+[event(16, 2048, 1, 0)]+rows[9:]):
            with self.assertRaises(ValueError):
                check(wrong)

    def test_only_namespace_can_change(self):
        stamps = {k: {'staged': {'disk_sha256': digest, 'profile': f.PROFILE}, 'normalized_adt': 'same', 'trace': k,
                      'capture': 'kqueue-park-v1', 'nvme_readonly': True, 'descriptor_sha256': 'identical'}
                  for k, digest in f.DIGESTS.items()}
        triad.controls(stamps)
        for key in ('normalized_adt', 'capture', 'nvme_readonly', 'descriptor_sha256'):
            bad = copy.deepcopy(stamps)
            bad['match'][key] = 'wrong'
            with self.assertRaises(ValueError):
                triad.controls(bad)
        bad = copy.deepcopy(stamps)
        bad['bad-table']['staged']['profile'] = 'virt-pair'
        for wrong in (bad, {'match': stamps['match']}, dict(reversed(list(stamps.items())))):
            with self.assertRaises(ValueError):
                triad.controls(wrong)
