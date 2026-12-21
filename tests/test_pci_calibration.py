"""Host-only synthetic TCG captures; no EFI execution or device I/O."""
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import pci_calibration as p


def cpu(pc, *, lr=p.RETURN, x0=1, sp=0x70000000):
    regs = [x0, 2]+[0]*28+[lr]
    fields = ''.join(('\n' if (i+1) % 3 == 0 else ' ')+f'X{i:02d}={v:016x}' for i, v in enumerate(regs))
    return f' PC={pc:016x}{fields}  SP={sp:016x}\nPSTATE=0000000000000005 ---- EL1h\n'.encode()


def uart(data):
    return b''.join(f'pl011_write addr 0x000 value 0x000000{x:02x} reg DR\n'.encode() for x in data)


def sample():
    entry = cpu(p.IMAGE_PCS[0])
    core = cpu(0x482011b4)
    con = cpu(p.CONOUT)
    done = cpu(p.RETURN, x0=0)
    return b'Boot\n'+p.BODY+p.MENU, (uart(b'Boot\n')+entry+core+con+uart(p.BODY)+done+uart(p.MENU)), entry, core, done


def detailed_rows():
    stack, base = 0x70000000, 0x70000000-0x60-0x8d0
    rows = []

    def add(pc, sp, pos, lr=0, regs=()):
        registers = [*regs, *([0]*(30-len(regs))), lr]
        rows.append((pc, registers, sp, 5, pos))

    def con(start, stop):
        add(0x48201154, stack-0x60, start)
        add(p.CONOUT, stack-0xf0, start, 0x482011a8, (6,))
        add(0x482011a8, stack-0xf0, stop, 0x482011a8)

    add(0x48201000, stack, 0, p.RETURN, (1, 2))
    con(0, 19)
    add(0x48201094, stack-0x60, 19)
    add(0x482011b4, stack-0x60, 19, 0x482010fc, (1, 2))
    add(0x482012dc, base, 19, 0x482012dc)
    for handle in (13, 14):
        add(0x4820149c, base, 19, 0, (3, 4, 1, handle, 5, 0xffffffffffffffff, 0))
        add(0x482014f0, base-0x80, 19, 0x482014f0)
        add(0x48201640, base-0x80, 19, 0, (handle+40, 5))
        add(0x48201678, base-0xb0, 19, 0x48201678)
        add(0x48201610, base-0x80, 19, 0x48201610)
    add(0x482010fc, stack-0x60, 19, 0, (7,))
    con(19, 31)
    add(0x4820111c, stack-0x60, 31)
    con(31, 47)
    add(0x4820113c, stack-0x60, 47)
    add(p.RETURN, stack, 47)
    return rows


class Calibration(unittest.TestCase):
    def test_pci_call_return_edges_cannot_be_replaced_by_console_success(self):
        report = p.calls(detailed_rows(), 0)
        self.assertEqual(report['locate_handle_returns'], 1)
        self.assertEqual(report['close_protocol_returns'], 2)
        self.assertEqual(report['get_location_returns'], 2)
        self.assertFalse(report['target_configuration_path_entered'])
        for row, register, bad in ((6, 0, 1), (8, 0, 1), (10, 30, 3), (16, 0, 1), (12, 3, 13), (14, 1, 22), (17, 0, 0)):
            rows = detailed_rows()
            rows[row][1][register] = bad
            with self.subTest(row=row, register=register), self.assertRaises(ValueError):
                p.calls(rows, 0)
        rows = detailed_rows()
        rows.insert(11, (0x482016d8, *rows[11][1:]))
        with self.assertRaisesRegex(ValueError, 'enumeration or console path'):
            p.calls(rows, 0)

    def test_requires_hardware_trace_edges_and_menu_after_return(self):
        serial, raw, entry, core, done = sample()
        self.assertTrue(p.classify(serial, raw)['efi_return_and_menu'])
        for bad in (raw.replace(entry, b''), raw.replace(core, b''), raw.replace(done, cpu(p.RETURN, x0=3)),
                    raw.replace(done, cpu(p.RETURN, x0=0, sp=0x70000010)), raw.replace(entry, entry*2),
                    raw.replace(core, cpu(0xdead)), raw.replace(done, b''), raw.replace(entry, cpu(p.IMAGE_PCS[0], lr=0x1234)),
                    raw.replace(core, core+b'pflash_io_write anything\n'), raw+b'virtio_blk_handle_write something\n'):
            with self.assertRaises(ValueError):
                p.classify(serial, bad)
        for bad in (serial[:-1], serial.replace(p.MENU, b''), serial.replace(b'MISSING', b'CPU')):
            with self.assertRaises(ValueError):
                p.classify(bad, raw)

    def test_argv_drift_cannot_stage_an_unexpected_device(self):
        with patch.object(p.probe, 'tcg_args', return_value=['qemu', '-device', 'nvme']) as build:
            with self.assertRaisesRegex(ValueError, 'sandbox argv drift'):
                p.command(Path('/nonexistent'), Path('/qemu'), Path('/firmware'))
            build.assert_called_once_with(Path('/nonexistent'), True, 768)


if __name__ == '__main__':
    unittest.main()
