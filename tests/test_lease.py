"""Synthetic P1 service edges and peripheral logs. No firmware or existing stamps required."""
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import lease
import lease_trace as t

SP = 0x80000
BOOT = b'BdsDxe: starting Boot0001 "UEFI Misc Device"\r\n'
UI = b'BdsDxe: loading Boot0000 "UiApp"\r\nBdsDxe: starting Boot0000 "UiApp"\r\n'
FLASH = b'pflash_io_write virt.flash1: offset:0x0000 size:4 value:0x700070 wcycle:0\n'
BLOCK = b'pflash_data_write_block virt.flash1: data offset:0x0000 size:4 value:0x1 counter:0x0000\n'
FAT = b'virtio_blk_handle_read vdev 0x44 req 0x66 sector 64 nsectors 1\n'
POWER = b''.join(f'arm_psci_call PSCI Call x0=0x{x:016x} x1=0x{0:016x} x2=0x{0:016x} x3=0x{0:016x} cpuid=0x0\n'.encode()
                 for x in (0x80000000, 0x84000050))


def sample(case):
    p = t.points(case)
    base = p['entry']-t.ENTRY
    data = bytearray(BOOT)
    rows = []
    def add(label, lr, *args, depth=400):
        regs = [*args, *([0]*(30-len(args))), lr]
        rows.append((label, tuple(regs), SP-depth, len(data)))
    def call(label, *regs, callee=None, status=0):
        ret = label+'_ret'
        add(callee or label, p[ret], *regs)
        add(ret, p[ret], status)
    def text(part):
        add('text', p['text_ret'], 555, SP-576, depth=576)
        data.extend(part.encode())
        add('text_ret', p['text_ret'], 0, depth=576)
    def memory(index):
        size = SP-128-32*index
        call('map', size, base+0x3018, size+16, size+8, size+24)
    add('entry', t.RETURN, 1, 2, p['entry'], depth=0)
    add('services', base+0x10c8, *t.FIRMWARE.values(), p['text'])
    parts = t.messages(case, 960000 if case in ('short', 'lease') else 0,
                       0x17bfc000 if case == 'lease' else 0x500000 if case == 'short' else 0)
    text(parts[0])
    if case != 'denali':
        call('locate', base+0x3000, 0, SP-200, status=0x800000000000000e if case == 'headless' else 0)
    if case in ('short', 'lease'):
        call('measure', 50000, callee='stall')
        memory(0)
    if case == 'lease':
        add('take', p['take_ret'], 2, 1, 65536, SP-88)
        for _ in range(2):
            call('nested', 0, 4, 1, SP-968, callee='take')
        add('take_ret', p['take_ret'], 0)
        memory(1)
        call('give', 0x48404000, 65536)
        memory(2)
    for part in parts[1:-1]:
        text(part)
    call('wait', 10000000 if case == 'denali' else 1000000, callee='stall')
    text(parts[-1])
    add('exit', t.RETURN, 0, depth=0)
    return rows, bytes(data)+UI


def cpu(case, row):
    label, regs, sp, _ = row
    words = [f' PC={t.points(case)[label]:016x}', *[f'X{i:02d}={n:016x}' for i, n in enumerate(regs)], f' SP={sp:016x}']
    text = ''.join(' '.join(words[i:i+3])+'\n' for i in range(0, len(words), 3))
    return (text+'PSTATE=0000000060000205 -ZC- EL1h\n').encode()


def device_log(case):
    rows, serial = sample(case)
    raw = bytearray(POWER+FLASH+BLOCK+FAT)
    pos = 0
    def uart(end):
        nonlocal pos
        for value in serial[pos:end]:
            raw.extend(f'pl011_write addr 0x000 value 0x{value:08x} reg DR\n'.encode())
        pos = end
    for row in rows:
        uart(row[3])
        raw.extend(cpu(case, row))
    raw.extend(FAT)
    uart(len(serial))
    if case == 'denali':
        for number in (21, 10, 36):
            raw.extend(cpu(case, ('locate_ret', (0, number, *([0]*28), 0x6c461dbc), SP, 0)))
    return bytes(raw), serial


def tamper(rows, label, register, occurrence=0):
    new = rows.copy()
    i = [i for i, r in enumerate(new) if r[0] == label][occurrence]
    _, regs, frame, n = new[i]
    regs = list(regs)
    regs[register] ^= 1
    new[i] = (label, tuple(regs), frame, n)
    return new


class Lease(unittest.TestCase):
    def test_four_profiles(self):
        for case in t.CASES:
            raw, console = device_log(case)
            rows, controls = t.parse(raw, console, case)
            self.assertEqual((rows, console), sample(case))
            self.assertEqual(controls['post_return_ui_aliases'], 3 if case == 'denali' else 0)
            result = t.verify_calls(case, rows, console)
            self.assertEqual(result['application_allocations'], int(case == 'lease'))
            self.assertEqual(result['conout_calls'], 37)
        with self.assertRaises(ValueError):
            t.points('external')
        with self.assertRaises(ValueError):
            t.verify_calls('denali', *sample('lease'))

    def test_complete_service_interval(self):
        rows, console = sample('lease')
        for i in range(len(rows)):
            for bad in (rows[:i]+rows[i+1:], rows[:i+1]+rows[i:]):
                with self.assertRaises(ValueError, msg=rows[i][0]):
                    t.verify_calls('lease', bad, console)
        for label in ('entry', 'services', 'text', 'text_ret', 'map', 'locate', 'stall', 'take', 'give', 'exit'):
            with self.assertRaises(ValueError):
                t.verify_calls('lease', tamper(rows, label, 30), console)
        for label in ('text_ret', 'map_ret', 'locate_ret', 'measure_ret', 'wait_ret', 'nested_ret', 'take_ret', 'give_ret', 'exit'):
            with self.assertRaises(ValueError):
                t.verify_calls('lease', tamper(rows, label, 0), console)

    def test_allocation_and_release(self):
        rows, console = sample('lease')
        for label, count, fields in (('take', 1, range(4)), ('give', 1, range(2)), ('map', 3, range(5)),
                                     ('services', 1, range(6)), ('stall', 2, [0])):
            for index in range(count):
                for reg in fields:
                    with self.assertRaises(ValueError):
                        t.verify_calls('lease', tamper(rows, label, reg, index), console)
        for idx in (1, 2):
            for field in (0, 1, 2, 30):
                with self.assertRaises(ValueError):
                    t.verify_calls('lease', tamper(rows, 'take', field, idx), console)
        i = next(i for i, r in enumerate(rows) if r[0] == 'give_ret')
        rows[i] = (*rows[i][:2], SP-416, rows[i][3])
        with self.assertRaises(ValueError):
            t.verify_calls('lease', rows, console)

    def test_report_and_bds_not_timeout(self):
        rows, console = sample('lease')
        for bad in (console[:-len(UI)], console+b'ASSERT', console.replace(b'HELD=1', b'HELD=0'),
                    console.replace(b'RELEASED', b'DECLINED'), console.replace(b'WANT=1', b'WANT=2'),
                    console.replace(b'MAPS=3', b'MAPS=2'), console.replace(b'P1 DONE', b'P1 LATE')):
            with self.assertRaises(ValueError):
                t.verify_calls('lease', rows, bad)
        for args in [('short', 960000, 0x10000000), ('lease', 1, 0x17bfc000), ('short', 960000, 123),
                     ('denali', 1, 0), ('headless', 0, 4096)]:
            with self.assertRaises(ValueError):
                t.messages(*args)

    def test_flash_and_fat_boundaries(self):
        raw, serial = device_log('lease')
        rows, _ = sample('lease')
        for row in [rows[1], rows[-1], next(r for r in rows if r[0] == 'take_ret')]:
            marker = cpu('lease', row)
            for bad in (FLASH, BLOCK, POWER, FAT, b'qemu_system_shutdown_request\n'):
                with self.assertRaisesRegex(ValueError, 'during P1'):
                    t.parse(raw.replace(marker, bad+marker, 1), serial, 'lease')
        for bad in (raw[:-1], raw+POWER, raw.replace(FLASH, b''), raw.replace(BLOCK, b''), raw.replace(FAT, b''),
                    raw+b'virtio_blk_handle_write\n', raw.replace(b' EL1h', b' EL2h', 1), raw[1:]):
            with self.assertRaises(ValueError):
                t.parse(bad, serial, 'lease')
        with self.assertRaises(ValueError):
            t.parse(raw, serial[:-1], 'lease')

    def test_denali_refusal_allows_one_identical_adjacent_snapshot_only(self):
        raw, serial = device_log('denali')
        expected, _ = sample('denali')
        offset = serial.index(b'\r\nP1 RESULT CPU')+len(b'\r\nP1 RESULT ')
        first = cpu('denali', next(r for r in expected if r[0] == 'text'))
        matches = [m for m in t.CPU.finditer(raw) if m[0] == first]
        text_positions = [row[3] for row in expected if row[0] == 'text']
        target = matches[text_positions.index(offset)]
        a, b = raw[:target.end()], raw[target.end():]
        self.assertEqual(t.parse(a+target[0]+b, serial, 'denali')[0], expected)
        for changed in (a+target[0]*2+b, a+FLASH+target[0]+b,
                        a+target[0].replace(b'X14=0000000000000000', b'X14=0000000000000001')+b,
                        raw[:matches[0].end()]+first+raw[matches[0].end():]):
            self.assertNotEqual(changed, raw)
            with self.assertRaises(ValueError):
                rows, _ = t.parse(changed, serial, 'denali')
                t.verify_calls('denali', rows, serial)

    def test_only_exact_ui_reuse_after_return(self):
        raw, serial = device_log('denali')
        for bad in (raw.replace(b'6c461dbc', b'6c461dbd'), raw.replace(b'X01=0000000000000015', b'X01=0000000000000014'),
                    raw+raw[raw.rindex(b' PC='):], raw[:raw.rindex(b' PC=')]):
            with self.assertRaises(ValueError):
                t.parse(bad, serial, 'denali')

    def test_no_external_or_preset_backing(self):
        with tempfile.TemporaryDirectory() as work, patch.object(lease, 'firmware', side_effect=AssertionError):
            tmp = Path(work).resolve()
            with self.assertRaises(ValueError):
                lease.command(tmp, 'lease', b'wrong')
            link = tmp/'link'
            link.symlink_to(tmp)
            with self.assertRaises(ValueError):
                lease.private(link)
            with self.assertRaises(ValueError):
                lease.command(tmp, 'lease', bytes(6144))
            lease.store(tmp/'private', b'test')
            with self.assertRaises(FileExistsError):
                lease.store(tmp/'private', b'again')
            os.link(tmp/'private', tmp/'another')
            with self.assertRaises(ValueError):
                lease.checked(tmp/'private', 16)
            with self.assertRaises(ValueError):
                lease.checked(link, 16)
