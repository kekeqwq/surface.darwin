from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import denali_timer_clear_active_usb as usb
from denali_timer_clear_tcg import check_trace
from denali_timer_preflight_tcg import STRIDE, verify_frame
from r0 import sha


def mmio(direction, addr, value):
    size = 8 if addr == 8 else 4
    return (f'gicv3_redist_{direction} GICv3 redistributor 0x0 {direction}: offset {addr:#x} '
            f'data {value:#x} size {size} secure 0\n').encode()


def read(addr, value=0):
    return mmio('read', addr, value)


def write(addr, value=1 << 27):
    return mmio('write', addr, value)


class TimerClear(unittest.TestCase):
    setup = (write(0x10200) + write(0x10300) +
             b'arm_gt_cval_write gt_cval_write: timer 1 value 0x12345678\n'
             b'arm_gt_ctl_write gt_ctl_write: timer 1 value 0x2\n' +
             read(8, 0x1000011) + read(0x14, 6) + write(0x14, 4) + read(0x14) +
             read(0x10100) + read(0x10c04) + read(0x10200, 1 << 27))
    clear = write(0x10280) + read(0x10200) + read(0x10300, 1 << 27) + write(0x10380) + read(0x10300)
    final = read(0x10100) + read(0x10200) + read(0x10300) + read(0x10c04)

    def test_both_stores_and_fresh_readback_required(self):
        trace = self.setup + self.clear + self.final
        self.assertEqual(check_trace(trace, 'wake-both', True), ('quiescent', (True, True)))
        for old, new in ((write(0x10280), write(0x10600)), (write(0x10380), write(0x10700)),
                         (write(0x10280), write(0x10280, 0xffffffff)), (write(0x10380), b''),
                         (write(0x10380), write(0x10380)*2), (read(0x10200), read(0x10200, 1 << 27)),
                         (self.final, b''), (self.final, self.final + write(0x10100)),
                         (self.final, self.final + b'arm_gt_ctl_write gt_ctl_write: timer 1 value 0x1\n')):
            with self.subTest(old=old, new=new), self.assertRaises(ValueError):
                check_trace(trace.replace(old, new), 'wake-both', True)

    def test_refusal_does_not_clear_either_bit(self):
        # Same seeded PPI state, wrong counter frequency: only TYPER may be read.
        trace = self.setup.split(read(0x14, 6))[0]
        self.assertEqual(check_trace(trace, 'context', True), ('context', (False, False)))
        with self.assertRaises(ValueError):
            check_trace(trace + write(0x10380), 'context', True)

    def test_green_does_not_substitute_for_either_witness(self):
        raw = bytearray(64*STRIDE)
        for y in range(64):
            for x in range(64):
                if (x ^ y) & 8 == 0:
                    struct.pack_into('<I', raw, y*STRIDE+4*x, 0xffffffff)
            if y < 16:
                for x, color in ((64, 0xff00ff00), (84, 0xffffffff), (104, 0xff0000ff)):
                    struct.pack_into('<16I', raw, y*STRIDE+4*x, *([color]*16))
        verify_frame(raw, 'quiescent', clears=(True, False))
        for wrong in (None, (False, True), (True, True), (False, False)):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                verify_frame(raw, 'quiescent', clears=wrong)
        raw[4*83] = 1
        with self.assertRaises(ValueError):
            verify_frame(raw, 'quiescent', clears=(True, False))

    def test_reject_obsolete_evidence_before_disk_access(self):
        for record in ({}, {'status': 'superseded'}, {'status': 'tcg_verified_v2', 'field_bundle': 'build'}):
            with patch.object(usb, 'load', return_value=record), patch.object(usb, 'disk') as disk:
                with self.assertRaises(ValueError):
                    usb.inputs()
                disk.assert_not_called()

    def test_only_switch_after_all_three_payloads_and_backup(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            root, overlay = base/'target', base/'overlay'
            for d in (root, overlay):
                (d/'EFI/UniXNU/Payloads').mkdir(parents=True)
            prior = b'previous menu'
            (root/usb.ACTIVE).write_bytes(prior)
            old = {usb.ACTIVE: sha(root/usb.ACTIVE)}
            for rel in usb.NEW:
                (overlay/rel).write_bytes(rel.encode())
            new = {rel: sha(overlay/rel) for rel in usb.NEW}
            dev = root.stat().st_dev
            (root/usb.ACTIVE).write_bytes(b'unknown')
            with self.assertRaises(ValueError):
                usb.stage(root, dev, overlay, old, new, prior)
            self.assertFalse((root/usb.BACKUP).exists())
            (root/usb.ACTIVE).write_bytes(prior)
            replace = usb.os.replace

            def switch(src, dest):
                self.assertEqual((root/usb.ACTIVE).read_bytes(), prior)
                self.assertEqual((root/usb.BACKUP).read_bytes(), prior)
                for rel in usb.NEW - {usb.ACTIVE}:
                    self.assertEqual(sha(root/rel), new[rel])
                return replace(src, dest)

            with patch.object(usb.os, 'replace', side_effect=switch) as changed:
                result = usb.stage(root, dev, overlay, old, new, prior)
            changed.assert_called_once_with(root/usb.PENDING, root/usb.ACTIVE)
            self.assertEqual(result, new | {usb.BACKUP: old[usb.ACTIVE]})
            self.assertFalse((root/usb.PENDING).exists())
