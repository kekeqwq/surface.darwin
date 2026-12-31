"""Validate synthetic Preboot paths, mount order, read-only provenance and negative controls."""
import copy
import hashlib
import json
import posixpath
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import virt_darwin as guest
import virt_darwin_bind as bind
import virt_darwin_view as view

SAMPLE = json.loads((ROOT/'evidence/darwin-bind-tcg.json').read_text())
RESULTS = SAMPLE['results']
OBS = SAMPLE['observations']


class PrebootLookup(unittest.TestCase):
    def test_public_matrix(self):
        digest = hashlib.sha256((json.dumps(RESULTS, sort_keys=True, indent=2)+'\n').encode()).hexdigest()
        self.assertEqual(digest, SAMPLE['verified_sha256'])
        self.assertEqual(tuple(SAMPLE['order']), bind.CASES)
        self.assertEqual(tuple(SAMPLE['paths']), bind.PATHS)
        self.assertEqual(len(set(SAMPLE['sentinel_sha256'].values())), 16)
        self.assertEqual(SAMPLE['symlink'], {bind.ALIAS: bind.TARGET})
        self.assertEqual(posixpath.normpath(posixpath.join(posixpath.dirname(bind.ALIAS), bind.TARGET)), bind.POINT)
        self.assertFalse(any(SAMPLE[k] for k in ('surface_executed', 'usb_staged', 'erase_authorized', 'install_ready')))
        view.compare(RESULTS, binding=True)
        for stage, case in enumerate(bind.CASES):
            result = RESULTS[case]
            observed = OBS[case]
            self.assertEqual(observed['mode'], f'tcgbind={stage+1}')
            self.assertEqual(observed['passes'], 2)
            self.assertEqual(result['el0'], 114)
            self.assertEqual(result['fallbacks_during_exec'], [1]*3)
            self.assertEqual([tuple(v) for v in result['mount_events']], view.mount_events('root')+bind.mount_events(case))
            log = '\n'.join(observed['console'])
            self.assertEqual(view.dialogue(log, case, binding=True), result['ticks'])
            self.assertEqual(result['layers'], bind.EXPECTED[case])
            space = observed['mount_order']
            self.assertEqual(space, ['md0', 'devfs', 'upper', 'outer', 'System', 'usr'][:3+stage])
            direct, point, alias, outer = result['layers'].split()
            self.assertEqual(point, alias)
            self.assertEqual((direct, outer), ('UUUUR-U', 'RD' if stage else 'R-'))
            self.assertEqual(observed['columns'][7:14], observed['columns'][14:21])
            self.assertEqual(result['same_link_vnode_reads'], 2+2*sum(result['followed_links_per_path']))
            for i, (label, real, visible, flags) in enumerate(observed['columns']):
                self.assertEqual(label, result['layers'].replace(' ', '')[i])
                if label == '-':
                    self.assertEqual((real, visible, flags), (None, None, None))
                else:
                    self.assertEqual(bind.identity(case, i), (space.index(real), space.index(visible)))
                    self.assertEqual(flags, 1 if visible in ('usr', 'System') else 33)
                self.assertEqual(result['bind_reads_per_path'][i], 2 if real in ('outer', 'System', 'usr') else 0)
                self.assertEqual(result['followed_links_per_path'][i], (1 if label == '-' else 2) if 14 <= i < 21 else 0)
        self.assertEqual(OBS['outer']['columns'][11], ['D', 'outer', 'outer', 33])
        self.assertEqual(OBS['both']['columns'][11][0], '-')  # No union fallback in the inner /usr bind.
        self.assertEqual(OBS['both']['columns'][4], ['R', 'md0', 'upper', 33])
        for case, key in [('both', 'seed'), ('system', 'qemu_pid')]:
            bad = copy.deepcopy(RESULTS)
            bad[case][key] = RESULTS['bare'][key]
            with self.assertRaises(ValueError):
                view.compare(bad, binding=True)

    def test_program_mode_isolated(self):
        self.assertEqual(guest.program_pins(False, view=True, binding=True)['init'][0], SAMPLE['programs']['init']['sha256'])
        self.assertNotEqual(guest.BIND_INIT, guest.VIEW_INIT)
        for args in ({}, {'cycle': True}, {'view': True, 'cycle': True}):
            with self.assertRaises(ValueError):
                guest.program_pins(False, binding=True, **args)
        for binding in ('yes', 1, None):
            with self.assertRaises(ValueError):
                guest.program_pins(False, view=True, binding=binding)
        with self.assertRaises(ValueError):
            guest.program_pins(True, view=True, binding=True)

    def test_link_component_and_plain_bind_miss(self):
        names = (*bind.WATCH, '_native_union_identity', '_bind_lookup', '_bindfs_mount', '_bindfs_getbackingvnode')
        s = {k: 4*i for i, k in enumerate(names, 1)}
        mounts = [10, 20, 30, 40, 50, 60]

        def pc(name, x=0):
            return f' PC={s[name]:016x} X00={x:016x} X01=0000000000000000\nX02=0000000000000000 X03=0000000000000000\n'

        root = pc(bind.LOOKUP)
        alias = root+pc(bind.LINK[0])+pc(bind.LINK[1])+root
        miss = pc('_open')+alias+pc('_bind_lookup')
        self.assertEqual(bind.file_op(miss, s, mounts, 'both', 18), (2, 1, 0, 1))
        self.assertEqual(bind.file_op(miss+root, s, mounts, 'outer', 19), (3, 1, 0, 1))
        # For path 14, the real volume is the /usr bind, not the upper APFS reported at path 0.
        sample = (pc('_open')+alias+pc('_bindfs_open')+(pc('_read')+pc('_bindfs_read'))*2+
                  pc('_sys_close')+pc('_bindfs_close')+pc('_statfs64')+alias+
                  pc('_native_union_identity', 60)+pc('_native_union_visflags', 60))
        self.assertEqual(bind.file_op(sample, s, mounts, 'both', 14), (4, 2, 2, 0))
        for i, bad in [(18, miss+root), (18, miss.replace(pc('_bind_lookup'), '')), (14, sample+pc('_write')),
                       (14, sample.replace(pc('_bindfs_read'), '', 1)), (14, sample.replace(alias, root, 1)),
                       (14, sample.replace(pc('_native_union_identity', 60), pc('_native_union_identity', 30)))]:
            with self.subTest(i=i), self.assertRaises(ValueError):
                bind.file_op(bad, s, mounts, 'both', i)
        path = ''.join(pc('_bindfs_mount', v)+pc('_bindfs_getbackingvnode', v+2) for v in mounts[3:])
        bind.check_mounts(path, s, mounts)
        with self.assertRaises(ValueError):
            bind.check_mounts(path, s, [*mounts[:4], 60, 50])
        with self.assertRaises(ValueError):
            bind.check_mounts(path.replace(pc('_bindfs_getbackingvnode', 42), pc('_bindfs_getbackingvnode', 52)), s, mounts)

    def test_el0_alias_target_content_and_mount_ids(self):
        boot = b'.'*16
        values = {k: k[0].encode()+bytes([k[1]])*15 for k in bind.LOCATIONS}
        startup = guest.trace.bootstrap_receipts(boot, 1)

        def receipt(*r):
            return 'init_receipt', r+(0,)*(8-len(r))

        for case in bind.CASES:
            checks = [receipt(0x72, 1), receipt(0x73, 1, 41)]
            for i, tag in enumerate(bind.EXPECTED[case].replace(' ', '')):
                checks.append(receipt(0x70, i, 1))
                if tag == '-':
                    checks.append(receipt(0x71, i, 2))
                else:
                    _, fs = bind.identity(case, i)
                    value = values[tag, i % 7 if i < 21 else i]
                    checks.append(receipt(0x71, i, 0, *struct.unpack('<QQ', value), 200+fs, 2 if fs == 2 else 3,
                                          1 if fs > 3 else 33))
            beats = [receipt(64, n, 1, *struct.unpack('<QQ', boot)) for n in range(1, 6)]
            rows = startup[:9]+checks+startup[9:]+checks+beats
            bind.receipts(rows, case, values, boot, (1, 5))
            for pos, reg in ((10, 2), (12, 3), (12, 6), (22, 2), (26, 5), (26, 7), (74, 2), (111, 1)):
                bad = rows.copy()
                name, regs = bad[pos]
                bad[pos] = name, (*regs[:reg], regs[reg]^1, *regs[reg+1:])
                with self.subTest(case=case, pos=pos, reg=reg), self.assertRaises(ValueError):
                    bind.receipts(bad, case, values, boot, (1, 5))
