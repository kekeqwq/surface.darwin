/* Standalone EL1 control, never part of XNU. Include the generated field observer. */
#include <denali_return.inc>
unsigned num_static_trust_caches, num_engineering_trust_caches;
_Bool trust_cache_static_init, trust_cache_static_loaded;

static const struct sample {
    unsigned step, saved, phase, result, init, loaded, fixed, engineering;
} cases[] = {
    {46, 11, 15, 0, 1, 1, 2, 1},
    {47, 11, 15, 0, 1, 0, 0, 0},
    {48, 11, 15, 0, 1, 1, 2, 0},
    {49, 11, 15, 0, 1, 1, 1, 2},
    {49, 9, 9, 0xdc008017, 0, 0, 0, 0},
    {49, 15, 15, ~0u, 1, 1, 254, 254},
    {48, 11, 15, 0, 1, 1, 255, ~0u},
    {49, 11, 15, 1, 1, 1, 0x100, 1},
    {49, 0, 15, 0, 1, 1, 2, 1},
    {49, 3, 15, 0, 1, 1, 2, 1},
    {49, 11, 9, 0, 1, 1, 2, 1},
    {49, 11, 31, 0, 1, 1, 2, 1},
    {49, 27, 15, 0, 1, 1, 2, 1},
    {45, 11, 15, 0, 1, 1, 2, 1},
    {50, 11, 15, 0, 1, 1, 2, 1},
};
static volatile unsigned pixels[2880*32+2];
static void uart(unsigned c)
{
    volatile unsigned *u = (volatile unsigned *)0x09000000;
    while (u[6] & 32) {}
    *u = c;
}
static void put(unsigned value)
{
    for (int n = 28; n >= 0; n -= 4) uart("0123456789abcdef"[(value >> n) & 15]);
}
void main_test(void)
{
    unsigned long el;
    __asm__ volatile("mrs %0, CurrentEL" : "=r"(el));
    for (unsigned i = 0; i < sizeof(cases)/sizeof(cases[0]); ++i) {
        const struct sample *s = cases+i;
        stored_result = stored_phase = loads = 0;
        trust_cache_static_init = s->init;
        trust_cache_static_loaded = s->loaded;
        num_static_trust_caches = s->fixed;
        num_engineering_trust_caches = s->engineering;
        denali_return_save(s->result, s->saved);
        if (i < 8) denali_return_save(~s->result, 15);
        for (unsigned n = 0; n < 2880*32+2; ++n) pixels[n] = 0x12345678;
        denali_return_draw(pixels+1, s->step, s->phase);
        unsigned checksum = 2166136261u;
        for (unsigned n = 0; n < 2880*32+2; ++n) checksum = (checksum ^ pixels[n])*16777619u;
        struct denali_ec0_packet p = {0};
        const unsigned valid = denali_return_pack(&p, s->step, s->phase);
        put((unsigned)el); put(i); put(valid); put(p.offset); put(p.instruction); put(p.context); put(checksum); uart('\n');
    }
    while (*(volatile unsigned *)0x09000018 & 8) {}
    __asm__ volatile("mov x0, #8\n\tmovk x0, #0x8400, lsl #16\n\thvc #0" ::: "x0", "memory");
    for (;;) __asm__ volatile("wfe");
}
__asm__(".text\n.global _start\n_start:\n\tmov x0,#0x47000000\n\tmov sp,x0\n\tb main_test");
