#ifndef DENALI_ROOT_LOOP_H
#define DENALI_ROOT_LOOP_H

/* Positive D2 steps only. The earlier 12 markers use the same physical cells.
 * S138 starts a clean block in the unused part of the second row. A later
 * exception label can cover it, so neither row is accepted on its own. */
static inline int
denali_interval_step(unsigned step)
{
    return step >= 126 && step <= 140;
}

static inline void
denali_interval_tile(volatile unsigned *bank, unsigned pitch, unsigned step)
{
    if (!bank || (pitch != 800 && pitch != 2880) || !denali_interval_step(step)) return;
    if (step >= 138) {
        unsigned start = 16 + 32*(step-138);
        unsigned width = step == 138 ? 96 : 32;
        unsigned color = step == 139 ? 0xffffa000U : 0xff20e040U;
        for (unsigned y = 0; y < 32; ++y) {
            volatile unsigned *cell = bank + y*pitch + start;
            for (unsigned x = 0; x < width; ++x) {
                cell[x] = x < 24 ? color : 0xff000000U;
            }
        }
        return;
    }
    unsigned start = step < 136 ? 640 + 16 * (step - 126) : 608 + 16 * (step - 136);
    for (unsigned y = 0; y < 32; ++y) {
        volatile unsigned *cell = bank + y*pitch + start;
        for (unsigned x = 0; x < 16; ++x) {
            cell[x] = x < 12 ? 0xff20e040U : 0xff000000U;
        }
    }
}
#endif
