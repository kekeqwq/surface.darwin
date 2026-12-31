#ifndef DENALI_MATCH_MAP_H
#define DENALI_MATCH_MAP_H
/* Field-only single boot CPU. Left three slots retain the factory
 * convention, ten right slots start at the end of the return strip. */
static inline int
denali_interval_step(unsigned step)
{
    return step >= 126 && step <= 150;
}

static inline void
denali_interval_tile(volatile unsigned *bank, unsigned pitch, unsigned step)
{
    if (!bank || pitch != 2880 || !denali_interval_step(step)) return;
    unsigned start = step < 136 ? 640 + 16 * (step - 126) : 608 + 16 * (step - 136);
    unsigned width = 16, active = 12;
    unsigned color = 0xff20e040U;
    if (step >= 138) {
        if (step == 138) {
            for (unsigned y = 0; y < 32; ++y)
                for (unsigned x = 2560; x < 2880; ++x) bank[y*pitch+x] = 0xff000000U;
        }
        start = step <= 140 ? 16+32*(step-138) : 2560+32*(step-141);
        width = step == 138 ? 96 : 32;
        active = 24;
        if (step == 139 || step == 145 || step == 147 || step == 150) color = 0xffffa000U;
        else if (step == 148) color = 0xff00ffffU;
    }
    for (unsigned y = 0; y < 32; ++y) {
        volatile unsigned *cell = bank + y*pitch + start;
        for (unsigned x = 0; x < width; ++x) cell[x] = x < active ? color : 0xff000000U;
    }
}
#endif
