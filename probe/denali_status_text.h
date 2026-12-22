/* Compact Denali diagnostic readout. Four characters, 96 x 32 pixels.
 * Keep this in columns 0..95, outside the older grid starting at x=128. */
#define DENALI_STATUS_WIDTH 96U
#define DENALI_STATUS_HEIGHT 32U

static inline unsigned
denali_status_glyph(unsigned index, unsigned row)
{
    static const unsigned char glyphs[][7] = {
        {14,17,19,21,25,17,14}, {4,12,4,4,4,4,14},
        {14,17,1,2,4,8,31}, {30,1,1,14,1,1,30},
        {2,6,10,18,31,2,2}, {31,16,16,30,1,1,30},
        {14,16,16,30,17,17,14}, {31,1,2,4,8,8,8},
        {14,17,17,14,17,17,14}, {14,17,17,15,1,1,14},
        {15,16,16,14,1,1,30}, {31,16,16,30,16,16,31},
        {14,17,16,16,16,17,14},
    };
    return glyphs[index][row];
}

static __attribute__((noinline)) void
denali_status_draw(volatile unsigned *base, unsigned pitch, unsigned error,
    unsigned number, unsigned foreground)
{
    if (number > 999U || pitch < DENALI_STATUS_WIDTH) return;
    const unsigned indices[4] = {error ? 11U : 10U,
        number / 100U, number / 10U % 10U, number % 10U};
    for (unsigned y = 0; y < DENALI_STATUS_HEIGHT; ++y) {
        volatile unsigned *line = base + y*pitch;
        for (unsigned i = 0; i < 4; ++i) {
            const unsigned bits = y >= 2U && y < 30U ?
                denali_status_glyph(indices[i], (y-2U)/4U) : 0;
            for (unsigned x = 0; x < 24; ++x) {
                line[i*24+x] = x < 20 && (bits & (16U >> (x/4))) ?
                    foreground : 0xff000000U;
            }
        }
    }
}

#if defined(DENALI_SMP_SCREEN)
/* Two 48x16 labels in the right edge of the existing 32-row bank. */
static inline void
denali_smp_status_draw(volatile unsigned *base, unsigned pitch, unsigned code)
{
    if (pitch != 2880U || !((code >= 200U && code <= 215U) ||
        (code >= 300U && code <= 315U))) return;
    base += 2832U + (code >= 300U ? 16U*pitch : 0U);
    const unsigned indices[4] = {12U, code/100U, code/10U%10U, code%10U};
    for (unsigned y = 0; y < 16U; ++y) {
        for (unsigned i = 0; i < 4U; ++i) {
            const unsigned bits = y >= 1U && y < 15U ? denali_status_glyph(indices[i], (y-1U)/2U) : 0U;
            for (unsigned x = 0; x < 12U; ++x) {
                base[y*pitch+i*12U+x] = x < 10U && (bits & (16U >> (x/2U))) ?
                    0xffffffffU : 0xff000000U;
            }
        }
    }
}
#endif
