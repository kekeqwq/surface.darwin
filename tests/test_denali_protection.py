"""Offline only. Real replay tests skip when private build products are absent."""
import copy
import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import denali_protection as source
import denali_protection_bundle as bundle
import denali_protection_tcg as trace
import denali_protection_usb as release
from denali_protection import live
from r0 import sha


class Protection(unittest.TestCase):
    def test_recorded_photo(self):
        path = ROOT/'evidence/denali-lock-interval-live.json'
        self.assertEqual(sha(path), source.LIVE)
        doc = json.loads(path.read_bytes())
        row = doc['record']
        self.assertEqual(row['words'], [0xd2bb0201, 0, 0xff82676e])
        self.assertEqual(source.src.packet(*row['words'])['step'], 130)
        self.assertFalse(any(doc[k] for k in ('s130_return_confirmed', 'protection_returns_confirmed',
                                             's131_visible', 'fault_pc_known', 'machine_lockdown_return_confirmed')))
        for bit in range(96):
            words = row['words'].copy()
            words[bit//32] ^= 1 << (bit % 32)
            with self.subTest(bit=bit), self.assertRaises(ValueError):
                source.src.packet(*words)

    def test_source_and_calls(self):
        first = source.PRE+'\n'+source.PLK+'\n\n\tdenali_startup_mark(131);\n'+source.STACK+'\n\tdenali_startup_mark(132);'
        next_source = source.source(first)
        self.assertEqual(next_source, source.PRE+'\n\tdenali_startup_mark(131);\n'+source.PLK+
                         '\n\n\tdenali_startup_mark(132);\n'+source.STACK)
        for wrong in (first+first, next_source, first.replace('RNX', 'other')):
            with self.assertRaises(ValueError):
                source.source(wrong)
        self.assertEqual([k for k in trace.order() if k in ('prelink.return', 's131.return', 'plkdata.return',
                         's132.return', 'alloc.return', 'stack.return', 'bootdata.return', 's133.return')],
                         ['prelink.return', 's131.return', 'plkdata.return', 's132.return', 'alloc.return',
                          'stack.return', 'bootdata.return', 's133.return'])
        self.assertEqual(trace.order()[-1], trace.STOP)
        self.assertEqual([a for a, b in zip(trace.pins.CHECKS, trace.CHECKS, strict=True) if a != b],
                         [trace.pins.BODIES[trace.FINALIZE]])

    def test_release_and_narrow_separation(self):
        doc = json.loads(release.CANDIDATE.read_bytes())
        self.assertEqual(sha(release.CANDIDATE), release.PIN)
        self.assertEqual(doc['tcg_sha256'], sha(release.TCG))
        rec = json.loads(release.TCG.read_bytes())
        self.assertEqual(rec['narrow']['interval']['events'], trace.order())
        self.assertEqual(rec['narrow']['interval']['steps'], [48, *range(126, 136), 49])
        self.assertEqual(rec['narrow']['verified_pixels'], 16384)
        files = doc['manifest']['files']
        self.assertEqual(set(files), bundle.FILES)
        self.assertEqual(files[bundle.PAYLOAD+bundle.STEM], trace.IMAGE)
        self.assertNotIn(trace.WIN_IMAGE, files.values())
        self.assertEqual((doc['timeout_ms'], doc['default'], doc['autoload']), (-1, 'cpu-features', False))

    @unittest.skipUnless((live.DIR/'display.bmp').exists(), 'private camera input')
    def test_unsure_or_missing_progress(self):
        pixel = live.bmp((live.DIR/'display.bmp').read_bytes())
        self.assertEqual(live.decode(pixel)['step'], 130)
        for px, py in (live.GEOMETRY.progress[4], live.GEOMETRY.tags[-1], live.GEOMETRY.returns[2]):
            def broken(x, y, px=px, py=py):
                return (0, 0, 0) if abs(x-px) <= 6 and abs(y-py) <= 6 else pixel(x, y)
            with self.assertRaises(ValueError):
                live.decode(broken)

    @unittest.skipUnless((bundle.WINDOW/'cpu.log').exists(), 'private raw trace')
    def test_return_and_order_mutations(self):
        syms = json.loads((bundle.WINDOW/'run.json').read_bytes())['symbols']
        rows, irq = trace.records((bundle.WINDOW/'cpu.log').read_text(), syms)
        self.assertFalse(irq)
        geometry = trace.old.ranges()
        self.assertTrue(trace.interval(rows, syms, geometry)['lock_return_pc_seen'])
        for name in trace.CHANGED:
            i = next(i for i, row in enumerate(rows) if row.name == name)
            with self.subTest(name=name), self.assertRaises(ValueError):
                trace.interval(rows[:i]+rows[i+1:], syms, geometry)
            with self.assertRaises(ValueError):
                trace.interval(rows, syms | {name: syms[name]+4}, geometry)


class Attachment(unittest.TestCase):
    def test_port_is_exact_and_device_is_fresh(self):
        info = {'USB Vendor Name': 'SanDisk', 'USB Product Name': 'Cruzer Force', 'locationID': 0x01120000,
                'idVendor': 0x0781, 'idProduct': 0x557d, 'IOObjectClass': 'IOUSBHostDevice', 'bDeviceClass': 0}
        previous = {'identity': info | {'serial_match': hashlib.sha256(b'test').hexdigest()},
                    'session': 1, 'entry': 2, 'media_ids': [3, 4], 'interface': 5}
        media = {'IOObjectClass': 'IOMedia', 'Removable': True, 'Ejectable': True}
        children = [{'IOObjectClass': 'IOUSBHostInterface', 'IORegistryEntryID': 12},
                    {'IOObjectClass': 'IOUSBMassStorageDriver'}, {'IOObjectClass': 'IOBlockStorageDriver'},
                    media | {'IORegistryEntryID': 13, 'BSD Name': 'disk99', 'Whole': True, 'Leaf': False,
                             'Content': 'FDisk_partition_scheme', 'Size': release.usb.SIZE},
                    media | {'IORegistryEntryID': 14, 'BSD Name': 'disk99s1', 'Whole': False, 'Leaf': True,
                             'Content': 'DOS_FAT_32', 'Size': 30764171264}]
        root = info | {'locationID': 0x00132000, 'sessionID': 10, 'IORegistryEntryID': 11,
                       'USB Serial Number': 'test', 'kUSBSerialNumberString': 'test', 'IORegistryEntryChildren': children}

        def check(roots):
            return release.binding(roots, previous, 'disk99', 'disk99s1')

        self.assertEqual(check([root])['interface'], 12)
        for wrong in ([], [root, root], [root | {'sessionID': 1}], [root | {'IORegistryEntryID': 5}],
                      [root | {'locationID': 0x01120000}], [root | {'locationID': 0x00131000}],
                      [root | {'USB Serial Number': 'other', 'kUSBSerialNumberString': 'other'}]):
            with self.assertRaises(ValueError):
                check(wrong)
        changed = copy.deepcopy(root)
        changed['IORegistryEntryChildren'][-1]['Removable'] = False
        with self.assertRaises(ValueError):
            check([changed])
