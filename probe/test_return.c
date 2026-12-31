/* QEMU EL1 RAM test; not linked into either kernel. */
#include "denali_return.inc"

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
static void run(unsigned i)
{
    stored_result = stored_phase = loads = 0;
    const unsigned step = i == 0 || i == 9 ? 111 : i == 1 ? 54 : i == 2 ? 59 : i == 8 ? 47 : 46;
    const unsigned result = i == 1 ? 0xdc008017 : i == 2 ? ~0u : i == 3 ? 1 : 0;
    const unsigned phase = i == 0 ? 11 : i == 6 ? 9 : i == 11 ? 31 : 15;
    if (i != 4) denali_return_save(result, i == 5 ? 3 : i == 10 ? 27 : 11);
    if (i == 3) denali_return_save(0, 15);
    denali_return_note(71);
    denali_return_note(88);
    if (i != 7) denali_return_note(72);
    if (step != 111) denali_return_note(80);
    for (unsigned n = 0; n < 2880*32+2; n++) pixels[n] = 0x12345678;
    denali_return_draw(pixels+1, step, phase);
    unsigned checksum = 2166136261u;
    for (unsigned n = 0; n < 2880*32+2; n++) checksum = (checksum ^ pixels[n])*16777619u;
    struct denali_ec0_packet p = {0};
    const unsigned valid = denali_return_pack(&p, step, phase);
    put(i); put(valid); put(p.offset); put(p.instruction); put(p.context); put(checksum); uart('\n');
}
void main_test(void)
{
    for (unsigned i = 0; i < 12; ++i) run(i);
    while (*(volatile unsigned *)0x09000018 & 8) {}
    __asm__ volatile("mov x0, #8\n\tmovk x0, #0x8400, lsl #16\n\thvc #0" ::: "x0", "memory");
    for (;;) __asm__ volatile("wfe");
}
__asm__(".text\n.global _start\n_start:\n\tmov x0,#0x47000000\n\tmov sp,x0\n\tb main_test");
