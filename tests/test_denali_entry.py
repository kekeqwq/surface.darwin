import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import denali_entry_tcg as t


class FirstCpu(unittest.TestCase):
    def test_execution_order(self):
        pcs = [0x4cb97488]+[0x4cb90000+x for x in (0x905c,0x9060,0x9064,0x9078,0x9098,0x90a0,0x90a4,
            0x90a8,0x90bc,0x90c8,0x90d8,0x9124,0x9134,0x9140,0x914c,0x9154,0x915c,0x9164)]
        for y in range(64):
            if y:
                pcs.append(0x4cb99170)
            pcs.extend([0x4cb99174]*111+[0x4cb9918c])
        pcs.append(0x4cb99198)
        t.validate(pcs)
        for i in (0, 1, 5, 19, 132, 5050, len(pcs)-1):
            with self.assertRaises(ValueError):
                t.validate(pcs[:i]+pcs[i+1:])
        with self.assertRaises(ValueError):
            t.validate(pcs+[t.DONE])

    def test_pixels(self):
        data = bytearray(800*600*3)
        for y in range(64, 128):
            for x in range(96, 208):
                p = (y*800+x)*3
                if x//16 % 2 == 0:
                    data[p:p+3] = b'\xff'*3
        frame = b'P6\n800 600\n255\n'+data
        self.assertEqual(t.pixels(frame), '5e5946092d3d9580beca0a0020f1025fa132c41ce78072a7880a6439bca7c97e')
        data[(127*800+207)*3] = 0
        for bad in (frame[:-1], b'P6\n800 600\n255\n'+data):
            with self.assertRaises(ValueError):
                t.pixels(bad)
