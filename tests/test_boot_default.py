"""UEFI boot precedence and short-form ESP binding, using synthetic bytes only."""
import struct
import sys
import unittest
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from uuid import UUID

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import boot_default as b

FILENAME = r'\EFI\DENALI\UNIXNU.EFI'
SIGNATURE = UUID('12345678-9abc-def0-9000-123456789abc').bytes_le
ID = UUID('22222222-2222-4222-8222-222222222222').bytes
TARGET = b.Partition(ID, True, UUID('c12a7328-f81f-11d2-ba4b-00a0c93ec93b').bytes_le, 512, 1000000,
                     b.Destination(SIGNATURE, 1, 2048, 32768))
KEY, OTHER = 0x20, 0x0005
CONTENT = b'synthetic opaque loader bytes, never EFI or executed'


def text(value):
    return value.encode('utf-16le')+b'\0\0'


def variable(ids):
    return b.Variable(7, b''.join(struct.pack('<H', i) for i in ids))


def pieces(destination=TARGET.destination, filename=FILENAME):
    hd = struct.pack('<BBHIQQ16sBB', 4, 1, 42, destination.number, destination.start,
                     destination.size, destination.guid, 2, 2)
    raw = text(filename)
    return hd, struct.pack('<BBH', 4, 4, 4+len(raw))+raw, b'\x7f\xff\x04\x00'


def load_option(attributes=1, label='Denali 启动', optional=b'', path=None):
    path = b''.join(pieces()) if path is None else path
    return struct.pack('<IH', attributes, len(path))+text(label)+path+optional


def check(**kwargs):
    plan = {'order': variable((KEY, OTHER)), 'next_boot': b.BootNext.ABSENT, 'boot_current': None,
            'options': {KEY: b.Variable(7, load_option()), OTHER: b.Variable(7, b'not this target\0')},
            'inventory': (TARGET,), 'target': TARGET, 'filename': FILENAME, 'loader_bytes': CONTENT,
            'expected_sha256': sha256(CONTENT).hexdigest()}
    return b.verify(**(plan | kwargs))


class Paths(unittest.TestCase):
    def test_guid_endianness_and_path_bytes(self):
        hd, file, end = pieces()
        self.assertEqual(hd[24:40], bytes.fromhex('78563412bc9af0de9000123456789abc'))
        self.assertEqual(len(hd), 42)
        self.assertEqual(file[4:], text(FILENAME))
        self.assertEqual(b.option(load_option(path=hd+file+end)), b.Option(TARGET.destination, FILENAME))
        self.assertEqual(b.option(load_option(label='X')).filename, FILENAME)
        self.assertEqual(b.option(load_option(label='X'*80)).filename, FILENAME)

    def test_unsupported_path_forms_and_short_nodes(self):
        hd, file, end = pieces()
        for bad in (file+end, hd+end, hd+file, hd+file+b'\x7f\x01\x04\x00'+hd+file+end,
                    b'\x01\x01\x06\x00\x00\x00'+hd+file+end, hd+file+end+end,
                    hd[:2]+b'\x29\x00'+hd[4:]+file+end, hd[:-2]+b'\x01\x02'+file+end,
                    hd[:-1]+b'\x01'+file+end, hd+file[:2]+b'\xff\xff'+file[4:]+end,
                    hd+file[:-2]+b'X\0'+end, hd+file[:4]+b'\0\0'+file[6:]+end):
            with self.subTest(raw=bad), self.assertRaises(ValueError):
                b.option(load_option(path=bad))
        for name in (r'EFI\DENALI\UNIXNU.EFI', r'\EFI\DENALI\..\UNIXNU.EFI', r'\EFI\DENALI\.\UNIXNU.EFI',
                     '/EFI/DENALI/UNIXNU.EFI', r'\EFI\Denali\UNIXNU.EFI', r'\EFI\\DENALI\UNIXNU.EFI',
                     FILENAME+'\0HIDDEN', FILENAME+':STREAM', FILENAME+'\\', r'\EFI\DENALI\UNIXNU.BIN'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                b.option(load_option(path=b''.join(pieces(filename=name))))

    def test_order_description_attributes_and_optional_data_encoding(self):
        raw = load_option()
        for bad in (raw[:5], raw[:-1], raw+b'\0', raw[:4]+b'\xff\xff'+raw[6:], load_option(label='\r'),
                    load_option(label='X'*81), load_option(label=''), load_option(optional=b'-v'),
                    load_option(attributes=0), load_option(attributes=9), load_option(attributes=3),
                    load_option(attributes=0x101), load_option(attributes=0x80000001), raw[:6]+b'\x00\xd8'+raw[8:]):
            with self.subTest(raw=bad), self.assertRaises(ValueError):
                b.option(bad)


class BootPriority(unittest.TestCase):
    def test_preference_does_not_certify_actual_start(self):
        self.assertEqual(check(), b.Selection(True, None))
        current = b.Variable(6, struct.pack('<H', KEY))
        self.assertEqual(check(boot_current=current), b.Selection(True, True, False))
        self.assertEqual(check(boot_current=replace(current, data=b'\x05\0')), b.Selection(True, False, False))
        with self.assertRaises(ValueError):
            check(boot_current=replace(current, attributes=7))

    def test_boot_next_and_priority_are_distinct_from_boot_current(self):
        current = b.Variable(6, struct.pack('<H', KEY))
        for kwargs in ({'order': variable((OTHER, KEY))}, {'next_boot': variable((KEY,))},
                       {'next_boot': variable((OTHER,))}, {'next_boot': b.Variable(7, b'')}, {'next_boot': None},
                       {'order': variable((KEY, KEY))}, {'order': b.Variable(7, b'\x20')},
                       {'order': b.Variable(6, variable((KEY, OTHER)).data)},
                       {'options': {KEY: b.Variable(7, load_option())}},
                       {'options': {KEY: b.Variable(6, load_option()), OTHER: b.Variable(7, b'opaque enough')}}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                check(boot_current=current, **kwargs)
        fallback = r'\EFI\BOOT\BOOTAA64.EFI'
        raw = b.Variable(7, load_option(path=b''.join(pieces(filename=fallback))))
        with self.assertRaises(ValueError):
            check(options={KEY: raw, OTHER: b.Variable(7, b'other bytes')})
        # The filename is only acceptable when *explicitly* selected by the first persistent entry.
        self.assertTrue(check(filename=fallback, options={KEY: raw, OTHER: b.Variable(7, b'other bytes')}).configured_first)

    def test_hd_geometry_binding_and_removable_clone(self):
        copy = replace(TARGET, internal=False, disk=bytes.fromhex('33110000000000000000000000000001'))
        for items in ((), (copy,), (TARGET, copy), (TARGET, TARGET), (TARGET, replace(copy, destination=replace(copy.destination, start=4096))),
                      (TARGET, replace(TARGET, type_guid=ID))):
            with self.subTest(items=items), self.assertRaises(ValueError):
                check(inventory=items)
        for field in ({'start': 4096}, {'size': 16384}, {'number': 2}, {'guid': UUID(bytes_le=SIGNATURE).bytes},
                      {'start': (1 << 64)-1, 'size': 4}, {'number': 0}, {'number': 129}, {'guid': bytes(16)}):
            other = replace(TARGET.destination, **field)
            with self.subTest(field=field), self.assertRaises(ValueError):
                check(options={KEY: b.Variable(7, load_option(path=b''.join(pieces(other)))), OTHER: b.Variable(7, b'opaque fake')})
        for target in (copy, replace(TARGET, type_guid=ID), replace(TARGET, capacity_blocks=2048+32768),
                       replace(TARGET, logical_block=4096)):
            with self.assertRaises(ValueError):
                check(target=target, inventory=(target,))

    def test_same_name_or_matching_path_does_not_bind_the_binary(self):
        for kw in ({'loader_bytes': CONTENT+b'\0'}, {'loader_bytes': b''}, {'loader_bytes': bytes((512 << 10)+1)},
                   {'expected_sha256': '0'*64}, {'filename': r'\EFI\DENALI\OTHER.EFI'}):
            with self.subTest(kw=tuple(kw)), self.assertRaises(ValueError):
                check(**kw)


if __name__ == '__main__':
    unittest.main()
