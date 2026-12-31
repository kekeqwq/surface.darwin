#ifndef DENALI_PREMATCH_H
#define DENALI_PREMATCH_H

/* Preserve all ten lockdown cells at x640..799. Once S049 has filled
 * x576..607 and cleared x608..639, use that black half for two new cells.
 * The renderer is shared by the 800-wide test window and the field display. */
static inline int
denali_interval_step(unsigned step)
{
    return step >= 126 && step <= 137;
}

static inline void
denali_interval_tile(volatile unsigned *bank, unsigned pitch, unsigned step)
{
    if (!bank || (pitch != 800 && pitch != 2880) || !denali_interval_step(step)) return;
    unsigned start = step < 136 ? 640 + 16 * (step - 126) : 608 + 16 * (step - 136);
    for (unsigned y = 0; y < 32; ++y) {
        volatile unsigned *cell = bank + y*pitch + start;
        for (unsigned x = 0; x < 16; ++x) {
            cell[x] = x < 12 ? 0xff20e040U : 0xff000000U;
        }
    }
}
#endif
