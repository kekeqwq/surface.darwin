"""Check the published last frame and the headless sampler without guest binaries."""
import hashlib
import json
import struct
import sys
import unittest
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import virt_darwin_screen as screen
import virt_darwin_trace as trace


class DarwinVideo(unittest.TestCase):
    def test_public_capture(self):
        meta = json.loads((ROOT/'evidence/darwin-screen-tcg.json').read_text())
        data = meta['result']
        result = (json.dumps(data, sort_keys=True, indent=2)+'\n').encode()
        self.assertEqual(hashlib.sha256(result).hexdigest(), meta['verified_sha256'])
        self.assertEqual(data['case'], 'dual')
        self.assertTrue(data['irq']['secondary_processor_up'])
        self.assertEqual(tuple(data['commands']), trace.commands('0a83f2fa'))
        self.assertEqual(len({frame['gop_sha256'] for frame in data['frames']}), 13)
        self.assertEqual([f['matched_rows'] for f in data['frames']], [6, 8, 10, 12, 14, 16, 18, 21, 23, 25, 27, 29, 31])
        png = (ROOT/'evidence/darwin-screen-tcg.png').read_bytes()
        self.assertEqual(hashlib.sha256(png).hexdigest(), data['png_sha256'])
        self.assertEqual(png[:8], b'\x89PNG\r\n\x1a\n')
        self.assertEqual(struct.unpack_from('>IIBB', png, 16), (800, 600, 8, 0))
        self.assertEqual(png[37:41], b'IDAT')
        pixels = zlib.decompress(png[41:41+int.from_bytes(png[33:37], 'big')])
        self.assertEqual(len(pixels), 801*600)
        self.assertEqual(pixels[::801], bytes(600))
        self.assertEqual(set(pixels), {0, 255})
        self.assertFalse(any(meta[key] for key in ('window_tested', 'surface_executed', 'usb_staged', 'install_ready')))

    def test_full_cell_cursor_and_padding(self):
        # A synthetic 8x16 glyph, in XNU LSB-first order, plus a reverse-video blank cursor.
        font = bytearray(4096)
        font[ord('d')*16] = 1
        frame = bytearray(800*600)
        row = 36*16*800
        frame[row] = 255
        for y in range(16):
            start = row+y*800+64
            frame[start:start+8] = b'\xff'*8
        screen.check_text(frame, [trace.PROMPT], font)
        for delta in (0, 1, 63, 64, 71, 72, 15*800+799):
            frame[row+delta] ^= 255
            with self.subTest(delta=delta), self.assertRaises(ValueError):
                screen.check_text(frame, [trace.PROMPT], font)
            frame[row+delta] ^= 255
        for lines in ([], ['x'*100, trace.PROMPT], [trace.PROMPT]*38, ['denali>']):
            with self.assertRaises(ValueError):
                screen.check_text(frame, lines, font)

    def test_reject_truncated_or_colored_readback(self):
        raw = bytes(4)+bytes([255, 255, 255, 0])*(800*600-1)
        blob = zlib.compress(raw)
        self.assertEqual(screen.unpack(blob), (raw, raw[::4]))
        for bad in (blob[:-2], blob+b'x', zlib.compress(raw[:-4]), zlib.compress(raw+b'x'),
                    zlib.compress(b'\xff'+raw[1:])):
            with self.assertRaises(ValueError):
                screen.unpack(bad)

    def test_only_temporary_headless_ram(self):
        argv = ['-machine', 'virt,accel=tcg,gic-version=3', '-m', '1024', '-monitor', 'none', '-nic', 'none',
                '-display', 'none', '-device', 'ramfb']+['-drive', 'firmware']*3
        self.assertEqual(screen.capture_args(argv)[-2:], ['-object', screen.BACKEND])
        for bad in (argv+['-object', 'other'], argv+['-drive', 'more'], argv+['ramfb'],
                    [s if s != 'none' else 'stdio' for s in argv]):
            with self.assertRaises(ValueError):
                screen.capture_args(bad)
