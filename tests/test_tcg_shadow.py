"""Synthetic trace controls for the isolated return-only TCG fixture."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import tcg_shadow as s
from test_pci_calibration import uart


def logs(serial):
    return b'pflash_io_write test\nvirtio_blk_handle_read test\n'+uart(serial)


class TcgShadow(unittest.TestCase):
    def test_needs_success_and_return_followed_by_a_new_menu(self):
        serial = b'\r\n'.join((s.MENU, s.MARKER, s.RETURN, s.MENU))
        self.assertTrue(s.check(serial, logs(serial))['returned_after_projection'])
        for bad in (serial.replace(s.MARKER,b'bad table'), serial.replace(s.RETURN,b'wrapper never returned'),
                    b'\r\n'.join((s.MENU, s.MENU, s.MARKER, s.RETURN)), serial+s.MARKER,
                    serial+b'ASSERT'):
            with self.assertRaises(ValueError):
                s.check(bad, logs(bad))
        for event in (b' PC=control\n', b'virtio_blk_handle_write synthetic\n', b'qemu_system_shutdown_request synthetic\n'):
            with self.assertRaisesRegex(ValueError, 'EBS filter or a forbidden device event'):
                s.check(serial, logs(serial)+event)
        with self.assertRaises(ValueError):
            s.check(serial, logs(serial+b'bad byte'))


if __name__ == '__main__':
    unittest.main()
