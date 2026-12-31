from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import denali_timer_snapshot as snap
from denali_handoff_marker import assemble
from denali_timer_preflight_tcg import STRIDE, verify_frame
from denali_timer_snapshot_tcg import check_trace
from r0 import sha


def mmio(address, data, op='read'):
    size = 8 if address == 8 else 4
    return (f'gicv3_redist_{op} GICv3 redistributor 0x0 {op}: offset {address:#x} '
            f'data {data:#x} size {size} secure 0\n').encode()


class TimerSnapshot(unittest.TestCase):
    def test_mutually_exclusive_with_clear_or_unprotected_probe(self):
        for flags in ({}, {'probe': True}, {'probe': True, 'wake': True, 'clear': True},
                      {'probe': True, 'wake': True, 'clear': True, 'clear_active': True}):
            with self.subTest(flags=flags), self.assertRaises(ValueError):
                assemble(Path('.'), snapshot=True, **flags)

    def test_stop_on_any_extra_timer_or_ppi_write(self):
        trace = (mmio(0x14, 6) + mmio(0x14, 4, 'write') + mmio(0x14, 0) +
                 b'arm_gt_cval_write gt_cval_write: timer 1 value 0x7fffffffffffffff\n'
                 b'arm_gt_ctl_write gt_ctl_write: timer 1 value 0x1\n' +
                 mmio(8, 0x1000011) + mmio(0x14, 0) + mmio(0x10c04, 0) +
                 mmio(0x10100, 0) + mmio(0x10200, 0) + mmio(0x10300, 0))
        check_trace(trace, 'timer')
        for extra in (mmio(0x10280, 1 << 27, 'write'), mmio(0x10380, 1 << 27, 'write'),
                      b'arm_gt_ctl_write gt_ctl_write: timer 1 value 0x0\n', b'gicv3_icc_dir_write DIR\n'):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                check_trace(trace + extra, 'timer')
        with self.assertRaises(ValueError):
            check_trace(trace.replace(mmio(0x10300, 0), b''), 'timer')

    def test_independent_edge_and_timer_bits_and_full_width(self):
        raw = bytearray(STRIDE*64)
        for y in range(64):
            for x in range(64):
                if not (x ^ y) & 8:
                    struct.pack_into('<I', raw, y*STRIDE+x*4, 0xffffffff)
            if y < 16:
                for i in range(9):
                    color = 0xff00ff00 if i == 0 else 0xffffffff if i == 3 else 0xff0000ff
                    struct.pack_into('<16I', raw, y*STRIDE+(64+20*i)*4, *([color]*16))
        verify_frame(raw, 'quiescent', snapshot='00100000')
        for wrong in ('01000000', '00100001', '0010000', '0010000x'):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                verify_frame(raw, 'quiescent', snapshot=wrong)
        raw[240*4] = 1
        with self.assertRaises(ValueError):
            verify_frame(raw, 'quiescent', snapshot='00100000')

    def test_snapshot_switch_retains_prior_backup_and_rejects_collisions(self):
        usb = snap.usb
        with tempfile.TemporaryDirectory() as tmp:
            root, src = [Path(tmp).resolve()/s for s in ('target', 'overlay')]
            for base in (root, src):
                (base/'EFI/UniXNU/Payloads').mkdir(parents=True)
            prior = b'clear-active-v2'
            (root/usb.ACTIVE).write_bytes(prior)
            (root/usb.BACKUP).write_bytes(b'older menu')
            old = {name: sha(root/name) for name in (usb.ACTIVE, usb.BACKUP)}
            for name in snap.NEW:
                (src/name).write_bytes(name.encode())
            new = {name: sha(src/name) for name in snap.NEW}
            dev = root.stat().st_dev
            switch = usb.SNAPSHOT
            (root/switch.pending).write_bytes(b'collision')
            with self.assertRaises(ValueError):
                usb.stage(root, dev, src, old, new, prior, switch)
            self.assertFalse((root/switch.backup).exists())
            (root/switch.pending).unlink()
            with patch.object(usb.os, 'replace', wraps=usb.os.replace) as change:
                result = usb.stage(root, dev, src, old, new, prior, switch)
                change.assert_called_once_with(root/switch.pending, root/usb.ACTIVE)
            self.assertEqual(result, old | new | {switch.backup: old[usb.ACTIVE]})
            self.assertEqual((root/switch.backup).read_bytes(), prior)
            self.assertEqual((root/usb.BACKUP).read_bytes(), b'older menu')
