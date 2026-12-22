import os
from pathlib import Path
import subprocess
import tempfile
import unittest


class DenaliStatusText(unittest.TestCase):
    def test_actual_renderer_and_pixel_bounds(self):
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / 'status'
            subprocess.run([os.environ.get('CC', 'cc'), '-std=c11', '-Wall', '-Wextra',
                            '-Werror', '-I', str(root / 'probe'), '-x', 'c', '-', '-o', str(exe)],
                           input=r'''
#include <assert.h>
#include "denali_status_text.h"
int main(void) {
    enum { pitch = 128, height = 34, sentinel = 0x12345678U };
    unsigned fb[pitch * height];
    for (unsigned i=0; i<pitch*height; ++i) fb[i]=sentinel;
    denali_status_draw(fb+pitch, 95, 0, 113, 0xffffffffU);
    for (unsigned i=0; i<pitch*height; ++i) assert(fb[i]==sentinel);
    denali_status_draw(fb+pitch, pitch, 0, 113, 0xffffffffU);
    unsigned count = 0;
    for (unsigned y=0; y<height; ++y) for (unsigned x=0; x<pitch; ++x) {
        unsigned pixel = fb[pitch*y+x];
        if (y==0 || y==height-1 || x>=96) assert(pixel==sentinel);
        else {
            assert(pixel==0xff000000U || pixel==0xffffffffU);
            count += pixel==0xffffffffU;
        }
    }
    assert(count>0);
    assert(fb[pitch*3] == 0xff000000U); /* S starts with the second column */
    assert(fb[pitch*3+4] == 0xffffffffU);
    denali_status_draw(fb+pitch, pitch, 1, 3, 0xffff4040U);
    assert(fb[pitch*3] == 0xffff4040U); /* E starts at the first column */
    assert(fb[pitch*3+20] == 0xff000000U);
    for (unsigned y=0; y<height; ++y) for (unsigned x=96; x<pitch; ++x)
        assert(fb[pitch*y+x]==sentinel);
    return 0;
}
''', text=True, check=True)
            subprocess.run([str(exe)], check=True)
