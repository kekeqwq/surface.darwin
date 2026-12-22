import os
from pathlib import Path
import subprocess
import tempfile
import unittest


class SmpBits(unittest.TestCase):
    def test_affinities_and_atomic_observer(self):
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp)/'smpbits'
            subprocess.run([os.environ.get('CC', 'cc'), '-std=c11', '-Wall', '-Wextra', '-Werror', '-pthread',
                            '-I', str(root/'probe'), '-x', 'c', '-', '-o', str(exe)], input=r'''
#include <assert.h>
#include <pthread.h>
#include "denali_smp_bits.h"
static unsigned slots[12];
static void *note(void *arg) {
    unsigned *ops = arg;
    for (unsigned i=0; i<10000; ++i) denali_smp_note(&slots[ops[0]], ops[1]);
    return 0;
}
int main(void) {
    assert(denali_smp_affinity_matches(0x80000100ULL, 0x100));
    assert(denali_smp_affinity_matches(0x80010000ULL, 0x10000));
    assert(!denali_smp_affinity_matches(0x10000ULL, 0));
    assert(!denali_smp_affinity_matches(0x100000000ULL, 0));
    assert(denali_smp_summary(&slots[11]) == 0);
    denali_smp_note(&slots[11], DENALI_SECONDARY_AFFINITY_OK);
    assert(denali_smp_summary(&slots[11]) == 2);
    pthread_t threads[4];
    unsigned ops[4][2] = {{11, DENALI_CPU_ON_OK}, {11, DENALI_SECONDARY_TIMER_IRQ},
                          {11, DENALI_SECONDARY_SGI0}, {3, DENALI_SECONDARY_TIMER_IRQ}};
    for (unsigned i=0; i<4; ++i) assert(pthread_create(&threads[i], 0, note, ops[i]) == 0);
    for (unsigned i=0; i<4; ++i) assert(pthread_join(threads[i], 0) == 0);
    assert(denali_smp_summary(&slots[11]) == 15);
    assert(denali_smp_summary(&slots[3]) == 4);
    assert(denali_smp_summary(&slots[0]) == 0);
    unsigned affinities[12] = {0};
    assert(denali_smp_sample(affinities, slots, 12, 0x10000) == 0);
    affinities[11] = 0x10000;
    affinities[5] = 0x100;
    assert(denali_smp_sample(affinities, slots, 12, 0x10000) == 215);
    assert(denali_smp_sample(affinities, slots, 12, 0x100) == 200);
    assert(denali_smp_sample(affinities, slots, 8, 0x10000) == 0);
    affinities[3] = 0x10000;
    assert(denali_smp_sample(affinities, slots, 12, 0x10000) == 0);
    return 0;
}
''', text=True, check=True, timeout=20)
            subprocess.run([str(exe)], check=True, timeout=10)
