/* Diskless EL1 only. Exercise the complete lockdown and root work-loop packet and tile code. */
#include <denali_return.inc>
#include <denali_status_text.h>
unsigned num_static_trust_caches, num_engineering_trust_caches;
_Bool trust_cache_static_init, trust_cache_static_loaded;

static volatile unsigned buffer[2880*32+2];
static void put(unsigned word)
{
    volatile unsigned *uart = (volatile unsigned *)0x09000000;
    for (int n = 28; n >= 0; n -= 4) {
        while (uart[6] & 32) {}
        *uart = "0123456789abcdef"[(word >> n) & 15];
    }
}
static void clear(void)
{
    for (unsigned i = 0; i < 2880*32+2; ++i) buffer[i] = 0x12345678;
}
static unsigned checksum(void)
{
    unsigned value = 2166136261u;
    for (unsigned i = 0; i < 2880*32+2; ++i) value = (value ^ buffer[i])*16777619u;
    return value;
}
void main_test(void)
{
    const unsigned steps[] = {126,127,128,129,130,131,132,133,134,135,125,141,~0u,126,135,132,133,134,136,137,136,137,137,
                              138,139,140,138,139,140,139,140};
    const unsigned widths[] = {2880,800,799,2881};
    unsigned long el;
    __asm__ volatile("mrs %0, CurrentEL" : "=r"(el));
    for (unsigned i = 0; i < sizeof(steps)/sizeof(steps[0]); ++i) {
        const unsigned step = steps[i];
        stored_result = stored_phase = loads = 0;
        trust_cache_static_init = i != 16;
        trust_cache_static_loaded = i != 16;
        num_static_trust_caches = i == 17 ? 255 : i == 16 ? 0 : 2;
        num_engineering_trust_caches = i == 16 ? 0 : 1;
        const unsigned phase = (i == 14 || i == 20 || i == 26) ? 9 : (i == 15 || i == 21 || i == 27) ? 31 : 15;
        denali_return_save(i == 16 ? 0xdc008017 : 0, (i == 13 || i == 22 || i == 28) ? 3 : 11);
        if (i < 10 || i == 18 || i == 19 || i == 29 || i == 30) denali_return_save(~0u, 15);
        clear();
        denali_return_draw(buffer+1, step, phase);
        struct denali_ec0_packet p = {0};
        unsigned valid = denali_return_pack(&p, step, phase);
        put((unsigned)el); put(i); put(step); put(valid);
        put(p.offset); put(p.instruction); put(p.context); put(checksum());
        clear();
        denali_status_draw(buffer+1, 2880, 0, step, ~0u);
        put(checksum());
        for (unsigned j = 0; j < 4; ++j) {
            clear();
            if (i >= 29) {
                /* A fresh S138 must retire a complete, stale opposite outcome. */
                denali_interval_tile(buffer+1, widths[j], step == 139 ? 140 : 139);
                denali_interval_tile(buffer+1, widths[j], 138);
            }
            denali_interval_tile(buffer+1, widths[j], step);
            put(checksum());
        }
        volatile unsigned *u = (volatile unsigned *)0x09000000;
        while (u[6] & 32) {}
        *u = '\n';
    }
    while (*(volatile unsigned *)0x09000018 & 8) {}
    __asm__ volatile("mov x0, #8\n\tmovk x0, #0x8400, lsl #16\n\thvc #0" ::: "x0", "memory");
    for (;;) __asm__ volatile("wfe");
}
__asm__(".text\n.global _start\n_start:\n\tmov x0,#0x47000000\n\tmov sp,x0\n\tb main_test");
