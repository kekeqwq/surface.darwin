import os
import subprocess
import tempfile
import unittest
from pathlib import Path


class DenaliDispatchFault(unittest.TestCase):
    def test_native_header_positive_and_negative(self):
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / 'dispatch'
            subprocess.run([os.environ.get('CC', 'cc'), '-std=c11', '-Wall', '-Wextra',
                            '-Werror', '-I', str(root / 'probe'), '-x', 'c', '-', '-o', str(exe)],
                           input=r'''
#include <assert.h>
#include "denali_dispatch_fault.h"
int main(void) {
    unsigned state = DENALI_DISPATCH_IDLE;
    assert(denali_dispatch_sync_class(0ULL) == DENALI_DISPATCH_UNDEFINED);
    assert(denali_dispatch_ec0_word_class(0ULL) == 0);
    for (unsigned top = 0; top < 8; ++top) {
        assert(denali_dispatch_ec0_word_class(((unsigned long long)top << 29) | 1ULL) == top);
        assert(denali_dispatch_ec0_word_class(((unsigned long long)top << 29) | 0x1fffffffULL) == top);
    }
    for (unsigned ec = 0; ec < 64; ++ec) {
        unsigned expect = ec == 0x20 || ec == 0x21 ? DENALI_DISPATCH_INSN_ABORT :
                          ec == 0x24 || ec == 0x25 ? DENALI_DISPATCH_DATA_ABORT :
                          ec == 0 ? DENALI_DISPATCH_UNDEFINED :
                          ec == 0x18 ? DENALI_DISPATCH_SYSTEM_TRAP :
                          ec == 0x3c ? DENALI_DISPATCH_BREAKPOINT : DENALI_DISPATCH_OTHER_SYNC;
        assert(denali_dispatch_sync_class(((unsigned long long)ec << 26) | 0x3ffffff) == expect);
        assert(!denali_dispatch_note(&state, expect));
        state = DENALI_DISPATCH_ARMED;
        assert(denali_dispatch_note(&state, expect));
        assert(!denali_dispatch_note(&state, DENALI_DISPATCH_PANIC));
        assert(state == expect);
        state = DENALI_DISPATCH_IDLE;
    }
    state = DENALI_DISPATCH_ARMED;
    assert(denali_dispatch_note(&state, DENALI_DISPATCH_PANIC));
    assert(!denali_dispatch_note(&state, DENALI_DISPATCH_DATA_ABORT));
    state = DENALI_DISPATCH_ARMED;
    state = DENALI_DISPATCH_IDLE;  /* Normal return, no diagnostic event. */
    assert(!denali_dispatch_note(&state, DENALI_DISPATCH_DATA_ABORT));
    return 0;
}
''', text=True, check=True)
            subprocess.run([str(exe)], check=True)
