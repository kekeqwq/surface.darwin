/* Diskless virt only. Emit three unmodified BGRX samples per trace point.
 * No decoder, expected data, thresholds or status decisions in the guest.
 * All 270 samples lie in the two 32-line banks, never in the rest of RAM. */
#if !defined(DENALI_INTERVAL_WIDE_TCG) || !defined(DENALI_COUNTS_WINDOW_TCG)
#error This observer is not part of a board or narrow screen build
#endif
void denali_wide_rgb(unsigned, unsigned, unsigned, unsigned);
__attribute__((noinline,used)) void
denali_wide_rgb(unsigned index, unsigned a, unsigned b, unsigned c)
{
    __asm__ volatile("" :: "r"(index), "r"(a), "r"(b), "r"(c) : "memory");
}

static inline unsigned
denali_wide_pixel(volatile const unsigned *pixels, unsigned i)
{
    unsigned x, y = 16;
    if (i < 140) {
        x = i/35*24 + i%5*4 + 2;
        y = (i%35)/5*4 + 4;
    } else if (i < 238) {
        unsigned n = i > 140 && i < 237 ? i-141 : 0;
        x = i == 237 ? 2778 : 138 + 24*(i-140 + n/8 + n/32);
    } else if (i < 242) {
        x = 2808 + (i-238)*20;
    } else if (i < 268) {
        y = 48;
        if (i < 250) x = 144 + (i-242)*64;
        else if (i < 260) x = 646 + (i-250)*16;
        else x = 2064 + (i-260)*64;
    } else {
        x = i == 268 ? 0 : 95;
        y = i == 268 ? 0 : 31;
    }
    return pixels[y*2880+x];
}

static __attribute__((noinline)) void
denali_wide_readback(volatile const unsigned *pixels, unsigned requested)
{
    __asm__ volatile("dsb sy" ::: "memory");
    for (unsigned i = 0; i < 270; i += 3) {
        unsigned a = denali_wide_pixel(pixels, i);
        unsigned b = denali_wide_pixel(pixels, i+1);
        unsigned c = denali_wide_pixel(pixels, i+2);
        denali_wide_rgb((requested << 8) | (i/3), a, b, c);
    }
}
