"""Synthetic tests for the SystemOS secondary mount. No archive, kernel, QEMU or disk device needed."""
import copy
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import app
import c2
import system
import system_build
import system_fixture as fixture
import system_trace as t


class System(unittest.TestCase):
    def test_fixed_flat_geometry(self):
        disk = fixture.geometry()
        self.assertEqual((disk.geometry.block, disk.geometry.lbas), (512, 5810176))
        self.assertEqual(disk.primary[512:], disk.backup[:-512])
        entry = disk.primary[512:640]
        self.assertEqual(struct.unpack_from('<QQ', entry, 32), (32768, 0x5827ff))
        self.assertEqual(entry[56:72].decode('utf-16le'), 'C2System')
        self.assertFalse(any(disk.primary[640:]))
        derived = system_build.transport()
        self.assertIn('C2SystemOnly'.ljust(20), derived['nvme_ro.c'])
        self.assertNotIn('C2Synthetic', derived['nvme_ro.c'])
        self.assertIn('ROOT_PAGES 718080u', derived['nvme_window.h'])
        self.assertIn('ROOT_SECTORS 5810176u', derived['nvme_window.h'])
        self.assertEqual([x for x in fixture.descriptor().splitlines() if x.startswith(b'RW ')],
                         [b'RW 34816 FLAT "lead.bin" 0', b'RW 2848768 FLAT "payload.bin" 0',
                          b'RW 2848768 FLAT "payload.bin" 2848768', b'RW 77824 FLAT "tail.bin" 0'])
        self.assertEqual(sum(n for _, n, _ in fixture.SLICES), fixture.SECTORS*512)
        ex = [{'virtual-size': n, 'filename': name, 'format': 'FLAT'} for name, n, _ in fixture.SLICES]
        data = {'cid': 1, 'parent-cid': 0xffffffff, 'create-type': 'twoGbMaxExtentFlat', 'extents': ex}
        info = {'virtual-size': fixture.SECTORS*512, 'format': 'vmdk', 'format-specific': {'data': data}}
        fixture.check_layout(info)
        for bad in (dict(info, format='raw'), {**info, 'backing-filename': 'other'}, {**info, 'virtual-size': 0}):
            with self.assertRaises(ValueError):
                fixture.check_layout(bad)
        ex[0]['filename'] = '../foreign.bin'
        with self.assertRaises(ValueError):
            fixture.check_layout(info)

    def test_private_namespace(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d).resolve()
            tmp = root/'tcg-system-test'
            tmp.mkdir(mode=0o700)
            with patch.object(fixture.volumes, 'ARTIFACTS', root):
                fixture.private(tmp)
                alias = root/'tcg-system-link'
                alias.symlink_to(tmp)
                with self.assertRaises(ValueError):
                    fixture.private(alias)
                tmp.chmod(0o755)
                with self.assertRaises(ValueError):
                    fixture.private(tmp)
                tmp.chmod(0o700)
                for name, data in ((fixture.FILE, fixture.descriptor()), ('lead.bin', b'a'), ('tail.bin', b'b'),
                                   ('payload.bin', b'c')):
                    (tmp/name).write_bytes(data)
                    (tmp/name).chmod(0o400)
                with (patch.object(fixture, 'inputs', return_value=(None, None, {})),
                      patch.object(fixture, 'layout', return_value=b''), patch.object(fixture, 'SIZE', 1),
                      patch.object(fixture, 'components', return_value=(b'a', b'b')),
                      patch.object(fixture.cryptex, 'RAW', tmp/'payload.bin'),
                      patch.object(fixture.subprocess, 'check_output') as qemu):
                    with self.assertRaisesRegex(ValueError, 'source may not back'), fixture.disk(tmp, 'verified'):
                        self.fail('same inode')
                    desc = tmp/fixture.FILE
                    desc.chmod(0o600)
                    desc.write_bytes(fixture.descriptor().replace(b'lead.bin', b'evil.bin'))
                    desc.chmod(0o400)
                    with self.assertRaisesRegex(ValueError, 'namespace component'), fixture.disk(tmp, 'verified'):
                        self.fail('descriptor mutation')
                    qemu.assert_not_called()

    def test_bad_table_changes_one_byte(self):
        # Keep allocations small: layout and controller dimensions are separately tested at the real sizes.
        with patch.object(fixture, 'TABLE', 4096), patch.object(fixture, 'TAIL', 32768):
            page, table = bytes([1])*4096, b'\x42'*4096
            lead, tail = fixture.components('verified', page, table)
            other, bad = fixture.components('bad-table', page, table)
            self.assertEqual(lead, other)
            self.assertEqual(lead[16 << 20:(16 << 20)+4096], page)
            self.assertEqual(tail[:4096], table)
            self.assertEqual(bad, tail[:4095]+b'\x43'+tail[4096:])
            for args in (('OS', page, table), ('verified', page, table[:-1]), ('bad-table', page[:-1], table)):
                with self.assertRaises(ValueError):
                    fixture.components(*args)

    def test_probe_isolation(self):
        for options in ({'app_case': 'cached'}, {'pair_case': 'match'}, {'store_case': 'create'}, {'root_bundle': b'x'},
                        {'apfs_case': 'match'}, {'md': 'hfs'}, {'virt_ro': True}, {'hid_case': 'input'}, {'gop_phase': 3},
                        {'commit': ('create', bytes(32))}, {'recovery_guard': True}):
            with self.assertRaises(ValueError):
                c2.stage(None, None, True, system_case='verified', **options)
        for case in ('OS', b'verified', 'match', 'wired', '../image'):
            with self.assertRaises(ValueError):
                c2.stage(None, None, True, system_case=case)
        for tags, options in (({}, {}), ({app.START: 1}, {'nvme': True}), ({}, {'nvme': True, 'screenshot': True}),
                              ({}, {'nvme': True, 'data_medium': 'external'})):
            with self.assertRaises(ValueError):
                c2.trace(None, {t.EVENT: 2, **tags}, True, 'system-verified', 'cortex-a710', **options)
        for prefix in ('pair-match', 'system-../image', 'system-OS'):
            with self.assertRaises(ValueError):
                c2.trace(None, {t.EVENT: 1}, True, prefix, 'cortex-a710', nvme=True)

    def test_same_snapshot_and_cache_order(self):
        req = (app.REQUEST, (7, 8, 1023, 2, 0, 42))
        read = (t.READ, (0, t.IMAGE+127, 2, 10240))
        finish = (t.COMPLETE, (7, 0, 1024))
        fills = [(t.READ, (0, t.HASHES+i, 1, 4096+i*4096)) for i in range(2)]
        checks = [(t.CHECK, (65, 0, 10240+i*4096, 4096, 19)) for i in range(2)]
        rows = [req, read, fills[0], checks[0], fills[1], checks[1], finish, req, read, *checks, finish]
        self.assertEqual(t.requests(rows, 7, 19), (2, 2048, 4, 2))
        for wrong in (rows[:-1], rows[1:], rows[:2]+rows[3:], rows[:2]+[fills[1]]+rows[3:], rows+rows, [req]+rows,
                      rows[:3]+[checks[1]]+rows[4:], rows[:-1]+[(t.COMPLETE, (7, 0, 512))],
                      [(app.REQUEST, (7, 8, fixture.SIZE//512-1, 2, 0, 42))]+rows[1:]):
            with self.assertRaises(ValueError):
                t.requests(wrong, 7, 19)

    def test_queue_and_rejected_table(self):
        rows = [(t.EVENT, (16, 0, t.BASE, 718080)), (t.READ, (0, t.BASE, 1, 123))]
        rows.extend((t.READ, (0, start, n, 128)) for start, n in t.table_pass())
        self.assertEqual(len(rows), 176)
        self.assertEqual(rows[-1][1][2], 28)
        self.assertEqual(t.transfers(rows, 99, 45, True)['verified_blocks'], 0)
        for wrong in (rows[:-1], rows+rows[-1:], rows+[(t.EVENT, (3,)), (t.READ, (0, t.IMAGE, 1, 77))]):
            with self.assertRaises(ValueError):
                t.transfers(wrong, 99, 45, True)
        calls = [(t.READ, (0, t.BASE, 1, 64)), (t.TCG_READ, (0, 64)), (t.WINDOW_READ, (12, 0, 64))]
        self.assertEqual(t.page_calls(calls, 12), [0])
        for wrong in (calls[:-1], calls[1:], calls[::2], calls+calls[-1:], calls[:2]+[(t.WINDOW_READ, (12, 0, 65))]):
            with self.assertRaises(ValueError):
                t.page_calls(wrong, 12)

    def test_controller_and_interrupted_wrapper(self):
        symbols = {s: i+100 for i, s in enumerate((t.TCG_READ, t.WINDOW_READ, '_OSRuntimeInitializeCPP', t.WINDOW, t.CLOSE, t.CLOSED, t.EVENT))}
        def pc(name):
            return f' PC={symbols[name]:016x} X00=1\n'
        gpt = ''.join('pci_nvme_io_cmd a\npci_nvme_read b\n' for _ in range(10))
        task = pc(t.TCG_READ)
        queue = pc(t.WINDOW_READ)+'pci_nvme_io_cmd a\npci_nvme_read b\n'
        change = pc('_OSRuntimeInitializeCPP')
        self.assertEqual(t.command_edges(gpt+task+queue, symbols), 0)
        self.assertEqual(t.command_edges(gpt+task+change+task+queue, symbols), 1)
        for middle in (task+change, task+task, task+change+task.replace('X00=1', 'X00=2'),
                       task+'pci_nvme_read bad\n'+task, '', task+pc(t.EVENT)+task):
            with self.assertRaises(ValueError):
                t.command_edges(gpt+middle+queue, symbols)
        pre = (t.ON+"pci_nvme_admin_cmd cid 0 sqid 0 opc 0x6 opname 'NVME_ADM_CMD_IDENTIFY'\n"
               "pci_nvme_io_cmd cid 1 nsid 0x1 sqid 1 opc 0x2 opname 'NVME_NVM_CMD_READ'\n"
               'pci_nvme_read cid 1 nsid 1 nlb 1 count 512 lba 0x0\n PC=1 \n')
        init = pc(t.WINDOW)+t.OFF+t.ON
        ops = ''.join(f'pci_nvme_admin_cmd cid {0x4100+i} sqid 0 opc {op:#x}\n' for i, op in enumerate((6, 6, 5, 1)))
        end = fixture.SECTORS
        for i, lba in enumerate((1, 2, 10, 18, 26, end-1, end-33, end-25, end-17, end-9, fixture.FIRST)):
            n = 1 if i in (0, 5) else 8
            if i == 10:
                ops += task+pc(t.WINDOW_READ)
            ops += (f'pci_nvme_io_cmd cid {0x5200+i} nsid 0x1 sqid 1 opc 0x2\n'
                    f'pci_nvme_read cid {0x5200+i} nsid 1 nlb {n} count {n*512} lba {lba:#x}\n')
        stop = pc(t.CLOSE)+pc(t.CLOSED)+t.OFF+pc(t.EVENT)
        good = pre+init+ops+stop
        self.assertEqual(t.controller(good, symbols, [0])[0]['reads'], 11)
        for wrong in (good.replace(t.OFF, '', 1), pre+init+ops+stop.replace(t.OFF, ''), good+'pci_nvme_write bad\n',
                      good.replace('lba 0x8000', 'lba 0x8001'), good.replace('opc 0x2', 'opc 0x1'), good.replace(pc(t.CLOSE), '')):
            with self.assertRaises(ValueError):
                t.controller(wrong, symbols, [0])

    def test_signed_policy_addresses(self):
        anchor = bytes(range(79))*5
        hdr = [(t.HEADER, (4176+i*544, 544, 909, 1, 90, 98)) for i in range(3)]
        window = [(app.CONFIG, (911, 1, t.IMAGE*4096, t.SIZE)), (app.CACHED, (911, 4720, t.TABLE)),
                  (t.HEADER, (8192, 544, 12288-395, 1, 90, 911+0xf8))]
        def policy(rows, key=anchor):
            return t.policy(rows, b'X'*9+key, 900, anchor)
        self.assertEqual(policy(hdr+window), (911, 90))
        with self.assertRaises(ValueError):
            policy(hdr+window, anchor[::-1])
        for rows in (hdr[::-1]+window, hdr[:2]+window, hdr+window[:-1]+hdr[1:2],
                     hdr+window[:1]+[(app.CACHED, (911, 4176, t.TABLE))]+window[-1:],
                     hdr+window[:-1]+[(t.HEADER, (8192, 544, 12288-395, 2, 90, 911+0xf8))]):
            with self.assertRaises(ValueError):
                policy(rows)

    def test_provider_binding(self):
        strings = {11: 'SystemOS', 12: t.apfs.FOREIGN, 13: t.POINT, 14: t.OLD, 15: t.CACHE, 16: t.PLIST}
        def lookup(i):
            return t.LOOKUP, (i, 1, 20, 21)
        proc = 23
        auth, digest = (app.AUTH, (77, 36, 0)), (app.AUTH, (77, 36, 44))
        request = (app.DIGEST, (38, 11, 44))
        rows = [(t.MOUNT, (proc, 99)), (t.EVENT, (5,)), lookup(13), (app.SELECT, (11, 78, 79, 64)), auth,
                (t.EVENT, (6,)), (app.DIGEST, (38, 12, 44)), request, digest, request, digest, (t.EVENT, (7,)),
                ('_mount', (proc,)), (t.EVENT, (8,)), lookup(13), (app.BIND, (38,)), auth, request, digest,
                (t.EVENT, (9,)), lookup(14), (t.EVENT, (18,)), lookup(15), (t.EVENT, (11,)), lookup(16),
                ('_unmount', (proc,))]
        with patch.object(t, 'file_reads'):
            t.binding(rows, strings.__getitem__, 77, 'SystemOS')
            for i, changed in ((0, (t.MOUNT, (proc, 0))), (6, request), (8, (app.AUTH, (78, 36, 44))),
                               (15, (app.BIND, (39,))), (16, (app.AUTH, (77, 37, 0))), (17, (app.DIGEST, (38, 11, 43))),
                               (20, lookup(15)), (22, (t.LOOKUP, (15, 0, 20, 21))), (-1, ('_unmount', (proc+1,)))):
                wrong = rows.copy()
                wrong[i] = changed
                with self.assertRaises(ValueError):
                    t.binding(wrong, strings.__getitem__, 77, 'SystemOS')

    def test_logical_files(self):
        rows = []
        for part, size in enumerate((753664, 1777)):
            rows.append((t.EVENT, (10, 0, size, part)))
            for off in range(0, size, 16384):
                length = min(size-off, 16384)
                block = (length+4095)//4096*4096
                idx = off//16384+46*part
                rows.extend(((t.FILE, (0, 99+part, 88, length, off, 2)), (t.VERIFY, (idx, 88, block)),
                             (t.EVENT, (20, idx, block, 1))))
            rows.append((t.EVENT, (11, 0, size, part)))
        t.file_reads(rows)
        for i, changed in ((-2, (t.EVENT, (20, 46, 4096, 0))), (-3, (t.VERIFY, (46, 89, 4096))),
                           (-4, (t.FILE, (0, 100, 88, 4096, 0, 2))), (4, (t.FILE, (0, 99, 88, 16384, 0, 2))),
                           (4, (t.FILE, (1, 99, 88, 16384, 16384, 2)))):
            wrong = rows.copy()
            wrong[i] = changed
            with self.assertRaises(ValueError):
                t.file_reads(wrong)
        with self.assertRaises(ValueError):
            t.file_reads(rows[:-5])

    def test_only_disk_changes(self):
        ref = {'desktop': False, 'nvme_readonly': True, 'normalized_adt': 1, 'descriptor_sha256': 2,
               'staged': {'disk_sha256': 3, 'md_sha256': 4, 'args': 'fixed'}}
        cases = {'verified': ref, 'bad-table': copy.deepcopy(ref)}
        with self.assertRaises(ValueError):
            system.controls(cases)
        cases['bad-table']['staged']['disk_sha256'] = 5
        system.controls(cases)
        cases['bad-table']['staged']['args'] = 'changed'
        with self.assertRaises(ValueError):
            system.controls(cases)
