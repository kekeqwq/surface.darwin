"""Synthetic lifecycle, byte coverage and timeout controls. Does not need an IPSW, QEMU or a real disk."""
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import app
import c2
import pair
import pair_build
import pair_fixture as fixture
from pair import CHECK, EVENT, READ, STARTS, TCG_READ


class Pair(unittest.TestCase):
    def test_derived_geometry_and_sidecar(self):
        snapshot = fixture.geometry()
        self.assertEqual(snapshot.geometry.block*snapshot.geometry.lbas, 128 << 20)
        self.assertEqual(snapshot.primary[512:], snapshot.backup[:-512])
        entry = snapshot.primary[512:640]
        self.assertEqual(struct.unpack_from('<QQ', entry, 32), (32768, 186367))
        self.assertEqual(snapshot.primary[640:], bytes(127*128))
        self.assertEqual(entry[56:68].decode('utf-16le'), 'C2Pair')
        transport = pair_build.transport()
        self.assertIn('C2PairOnly'.ljust(20), transport['nvme_ro.c'])
        self.assertNotIn('C2Synthetic', transport['nvme_ro.c'])
        self.assertIn('ROOT_PAGES 19200u', transport['nvme_window.h'])
        self.assertIn('ROOT_SECTORS 262144u', transport['nvme_window.h'])
        joined = fixture.bundle((b'a'*544, b'b'*544))
        self.assertEqual(struct.unpack_from('<8s7Q', joined), (b'VROOTB01', 1, 2, 1152, 64, 544, 608, 544))
        self.assertEqual(joined[64:], b'a'*544+b'b'*544)
        for heads in ([bytes(544)], [bytes(544)]*3, [bytes(543), bytes(545)]):
            with self.assertRaises(ValueError):
                fixture.bundle(heads)

    def test_isolation(self):
        for options in ({'app_case': 'cached'}, {'root_bundle': bytes(1)}, {'store_case': 'create'}, {'virt_ro': True},
                        {'apfs_case': 'match'}, {'commit': ('create', bytes(32))}, {'gop_phase': 4}, {'md': 'blank'}):
            with self.assertRaises(ValueError):
                c2.stage(None, None, True, pair_case='match', **options)
        for case in ('OS', 'SystemOS', 'App', 'wired', b'match'):
            with self.assertRaises(ValueError):
                c2.stage(None, None, True, pair_case=case)
        for options in ({}, {'nvme': True, 'screenshot': True}, {'nvme': True, 'data_medium': Path('external')}):
            with self.assertRaises(ValueError):
                c2.trace(None, {EVENT: 1}, False, 'pair-match', 'cortex-a710', **options)
        with self.assertRaises(ValueError):
            c2.trace(None, {EVENT: 1, app.START: 2}, False, 'pair-match', 'cortex-a710', nvme=True)

    def test_release_and_publication(self):
        initial = [(1, 0, 1, 2), (2, 2, 1, 0), (3, 0, 44, 1)]
        rejected = initial+[(4, 1, 77, 0), (4, 0, 44, 1), (5, 1, 1, 4)]
        pair.lifecycle('bad-table', rejected, [44, 77], [], [77, 44])
        both = initial+[(3, 1, 77, 2)]
        lost = both+[(6, 1, 77, 0), (4, 0, 44, 1), (7, 5, 1, 1)]
        pair.lifecycle('bad-media', lost, [44, 77], [77], [44])
        published = both+[(6, 1, 77, 1), (6, 0, 44, 1), (7, 0, 2, 2)]
        pair.lifecycle('match', published[:-2], [44, 77], [77, 44], [])
        pair.lifecycle('foreign', published, [44, 77], [77, 44], [])
        for case, events, start, free in [('bad-table', rejected, [], [44, 77]), ('bad-media', lost, [77], [77, 44]),
                                          ('bad-media', lost, [77, 44], [44]), ('match', published, [44, 77], []),
                                          ('match', both, [77, 44], []), ('foreign', published[:-1], [77, 44], [])]:
            with self.assertRaises(ValueError):
                pair.lifecycle(case, events, [44, 77], start, free)

    def test_exact_read_coverage(self):
        def read(lba, pages):
            return [(READ, (0, lba, pages, 65536))]+[(TCG_READ, (lba-pair.BASE+i, 65536+4096*i)) for i in range(pages)]
        prefix = [row for lba, n in pair.prefix() for row in read(lba, n)]
        self.assertEqual(sum(n for _, n in pair.prefix()), 145)
        req = [(app.REQUEST, (77, 512, 0, 8, 0, 1)), *read(STARTS[1], 1), (CHECK, (7, 0, 65536, 4096, 12))]
        def verify(case, rows):
            return pair.transfers(case, rows, [44, 77], [4, 7], 12)
        failure = [(EVENT, (10, 0, 5, 4096)), (EVENT, (9, 77, 0xe00002c1, 0))]
        verify('bad-media', prefix+req+failure)
        success = prefix+req+[(EVENT, (9, 77, 0, 4096)), (app.REQUEST, (44, 513, 7, 2, 0, 2)), *read(STARTS[0], 2),
                              (CHECK, (4, 0, 65536, 4096, 12)), (CHECK, (4, 1, 69632, 4096, 12)), (EVENT, (9, 44, 0, 1024))]
        pages, counts = verify('match', success)
        self.assertEqual((len(pages), counts), (148, [1, 1]))
        for i, wrong in [(-1, (EVENT, (9, 44, 0, 512))), (-2, (CHECK, (4, 1, 65536, 4096, 12))),
                         (-2, (CHECK, (7, 1, 69632, 4096, 12))), (-3, (CHECK, (4, 1, 65536, 4096, 12))),
                         (-4, (TCG_READ, (256, 69632))), (0, (READ, (0, 0, 1, 65536)))]:
            bad = success.copy()
            bad[i] = wrong
            with self.assertRaises(ValueError):
                verify('match', bad)
        for bad in (prefix+req, prefix+req+failure[:1], prefix+req+[(EVENT, (9, 77, 0, 4096))], prefix+req[1:]+failure,
                    prefix[:-1]+req[:1]+prefix[-1:]+req[1:]+failure, prefix+[(app.REQUEST, (77, 512, 65535, 2, 0, 1))],
                    prefix+[(app.REQUEST, (44, 512, -1, 8, 0, 1))]):
            with self.assertRaises(ValueError):
                verify('bad-media', bad)

    def test_full_bus_and_firmware_boundary(self):
        pre = ("pci_nvme_admin_cmd cid 1 sqid 0 opc 0x6 opname 'NVME_ADM_CMD_IDENTIFY'\n"
               "pci_nvme_io_cmd cid 8 nsid 0x1 sqid 1 opc 0x2 opname 'NVME_NVM_CMD_READ'\n"
               'pci_nvme_read cid 8 nsid 1 nlb 1 count 512 lba 0x0\n PC=100 \n')
        start, stop = ' PC=200 ', ' PC=300 '
        ops = ''.join(f'pci_nvme_admin_cmd cid {0x4100+i} sqid 0 opc {op:#x}\n' for i, op in enumerate((6, 6, 5, 1)))
        for i, lba in enumerate((1, 2, 10, 18, 26, 262143, 262111, 262119, 262127, 262135, 32768)):
            size = 1 if i in (0, 5) else 8
            ops += (f'pci_nvme_io_cmd cid {0x5200+i} nsid 0x1 sqid 1 opc 0x2\n'
                    f'pci_nvme_read cid {0x5200+i} nsid 1 nlb {size} count {size*512} lba {lba:#x}\n')
        good = pre+start+'\n'+ops+stop+'\n'
        self.assertEqual(pair.kernel_bus(good, 'foreign', start, stop, [0])['read_lba_count'][-1], (32768, 8))
        self.assertFalse(pair.kernel_bus(pre+stop, 'bad-policy', start, stop, [])['admin'])
        for bad in (good.replace('nlb 1 count 512 lba 0x0', 'nlb 1 count 512 lba 0x40000'),
                    good.replace('cid 8 nsid 1', 'cid 9 nsid 1'), good.replace('opc 0x2', 'opc 0x1', 1),
                    good.replace('lba 0x3ffff', 'lba 0x1ffff'), pre+ops+start+stop, pre+start+stop+ops,
                    good+stop, good+'pci_nvme_write cid 0\n', good.replace(stop, '')):
            with self.assertRaises(ValueError):
                pair.kernel_bus(bad, 'foreign', start, stop, [0])

    def test_missing_media_not_silent_success(self):
        dispatch = EVENT, (7, 0, 2, 2)
        request = '_IOSetRecoveryBoot', (2, 0, 1)
        pair.recovery('foreign', [dispatch, request])
        for rows in ([dispatch], [request, dispatch], [dispatch, request, request], [dispatch, (request[0], (1, 0, 1))]):
            with self.assertRaises(ValueError):
                pair.recovery('foreign', rows)
        with self.assertRaises(ValueError):
            pair.recovery('match', [request])

    def test_one_change_at_a_time(self):
        controls = {case: {'staged': {'disk_sha256': case if case in ('bad-media', 'bad-table') else 'baseline',
                                     'policies_sha256': case == 'bad-policy', 'args': 'equal'},
                           'normalized_adt': case == 'foreign'} for case in fixture.CASES}
        pair.controls(controls)
        controls['foreign']['staged']['args'] = 'rd=disk0'
        with self.assertRaises(ValueError):
            pair.controls(controls)
