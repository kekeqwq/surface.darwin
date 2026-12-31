from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
from denali_gic_field_bundle import MENU_WITNESSES, menu, observe_menu
from denali_gic_survey_tcg import BLUE, GREEN, RED, STRIDE, WHITE, decode


class DenaliGicField(unittest.TestCase):
    def test_only_manual_gic_entry_and_nonterminal_default(self):
        prior = '''version = 1
[boot]
timeout = -1
default = "simd-marker"
[kits]
autoload = false
[[driver]]
path = "Payloads/SimdMarker.efi"
[[entry]]
id = "simd-marker"
title = "Denali SIMD handoff - terminal test"
type = "xnu"
path = "Payloads/simd-marker.macho"
args = "window-auto=0"
confirm = "manual test"
[[entry]]
id = "cpu-features"
title = "CPU features - read-only EFI"
type = "efi"
path = "Payloads/CpuFeatures.efi"
'''
        result = menu(prior)
        self.assertIn('default = "cpu-features"', result)
        self.assertNotIn('SimdMarker.efi', result)
        self.assertIn('path = "Payloads/gic-marker.macho"', result)
        for bad in (prior.replace('timeout = -1', 'timeout = 1'), prior.replace('confirm = "manual test"', '')):
            with self.assertRaises(ValueError):
                menu(bad)
        log = '\n'.join(MENU_WITNESSES).encode()
        observe_menu(log)
        for bad in (log + b'\nMARKER ARMED:', log.replace(b'timeout -1 ms', b'timeout 1 ms'),
                    log.replace(b'GicMarker.efi', b'SimdMarker.efi')):
            with self.assertRaises(ValueError):
                observe_menu(bad)

    def test_whole_bit_cells_and_partial_abort(self):
        def frame(values, status):
            raw = bytearray(64*STRIDE)
            for y in range(64):
                for x in range(64):
                    struct.pack_into('<I', raw, y*STRIDE+x*4, WHITE if (x ^ y) & 8 == 0 else 0)
                for x in range(64, 80) if y >= 48 else ():
                    struct.pack_into('<I', raw, y*STRIDE+x*4, status)
            for i, value in enumerate(values):
                width = (32, 64, 64)[i]
                row = b''.join(struct.pack('<I', WHITE if value >> b & 1 else BLUE)*4
                               for b in reversed(range(width)))
                for y in range(16*i, 16*(i+1)):
                    start = y*STRIDE+64*4
                    raw[start:start+len(row)] = row
            return raw

        values = [0x37a0008, 0x1000001, 0x101000111]
        ok = frame(values, GREEN)
        self.assertEqual(decode(ok), values)
        self.assertEqual(decode(frame(values[:1], RED), 'data'), values[:1]+[0, 0])
        ok[STRIDE+65*4] ^= 1
        with self.assertRaises(ValueError):
            decode(ok)
        with self.assertRaises(ValueError):
            decode(frame(values[:1], GREEN))
