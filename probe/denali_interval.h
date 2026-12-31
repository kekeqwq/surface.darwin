#ifndef DENALI_INTERVAL_H
#define DENALI_INTERVAL_H

/* S126..135 are normal progress, not E015+ and not the SMP sample namespace.
 * The lower bank has no S050..52 before the unconditional S049 stop. Leave
 * S049 (x576..639), the label, security-extension slots and both edges alone. */
static inline int
denali_interval_step(unsigned step)
{
    return step >= 126 && step <= 135;
}

static inline void
denali_interval_tile(volatile unsigned *bank, unsigned pitch, unsigned step)
{
    if (!bank || (pitch != 800 && pitch != 2880) || !denali_interval_step(step)) return;
    unsigned start = 640 + 16 * (step - 126);
    for (unsigned y = 0; y < 32; ++y) {
        volatile unsigned *cell = bank + y*pitch + start;
        for (unsigned x = 0; x < 16; ++x) {
            cell[x] = x < 12 ? 0xff20e040U : 0xff000000U;
        }
    }
}
#endif
